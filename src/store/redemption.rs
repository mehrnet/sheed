//! Redemption store methods.

use super::*;
use crate::billing::Quota;

/// Generates credentials for one inbound while a redemption transaction is open.
///
/// The callback receives the subscription id, inbound protocol and settings,
/// existing users' credentials, and any subscription WireGuard private key so a
/// single keypair can be reused across inbounds.
pub type CredentialGenerator<'a> = dyn Fn(u64, &str, &serde_json::Value, &[serde_json::Value], Option<&str>) -> CredentialOutcome
    + Send
    + Sync
    + 'a;

impl PgStore {
    /// Atomically redeem a voucher and persist the resulting subscription.
    ///
    /// The uniqueness insert, quota activation, and state save commit
    /// together. A crash cannot burn a voucher without activating its quota.
    pub async fn redeem(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
    ) -> Result<RedeemResult, StoreError> {
        self.redeem_with_generator(key, token, target, now, None)
            .await
    }

    /// Redeem a voucher and provision the subscription's Access Group
    /// credentials, default route, assignments, and notifications in the same
    /// transaction. Replays repair missing credentials/routes idempotently.
    pub async fn redeem_with_generator(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
        generator: Option<&CredentialGenerator<'_>>,
    ) -> Result<RedeemResult, StoreError> {
        self.redeem_with_generator_checked(key, token, target, now, generator, None)
            .await
    }

    /// Like [`Self::redeem_with_generator`], but for a top-up authenticated by
    /// a subscription token it verifies the token still matches the row after
    /// locking the subscription, so a concurrent token rotation cannot let an
    /// old URL redeem another voucher.
    pub async fn redeem_with_generator_checked(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
        generator: Option<&CredentialGenerator<'_>>,
        expected_subscription_token: Option<&str>,
    ) -> Result<RedeemResult, StoreError> {
        self.redeem_with_generator_internal(
            key,
            token,
            target,
            now,
            generator,
            expected_subscription_token,
            None,
            now,
        )
        .await
    }

    /// Redeem and, when an idempotency key is supplied, complete that key in
    /// the same transaction as the redemption result. A crash can then never
    /// leave a committed redemption with an in-progress idempotency key. The
    /// response closure returns `None` when this outcome must be treated as a
    /// failure by the caller (for example an anonymous replay).
    #[allow(clippy::too_many_arguments)]
    pub async fn redeem_with_generator_checked_idempotent<F>(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
        generator: Option<&CredentialGenerator<'_>>,
        expected_subscription_token: Option<&str>,
        idempotency_key: Option<&str>,
        idempotency_now: u64,
        response: F,
    ) -> Result<RedeemResult, StoreError>
    where
        F: Fn(&RedeemResult) -> Option<serde_json::Value> + Send + Sync,
    {
        let response_ref: &(dyn Fn(&RedeemResult) -> Option<serde_json::Value> + Send + Sync) =
            &response;
        let completion = idempotency_key.map(|key| (key, response_ref));
        self.redeem_with_generator_internal(
            key,
            token,
            target,
            now,
            generator,
            expected_subscription_token,
            completion,
            idempotency_now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn redeem_with_generator_internal(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
        generator: Option<&CredentialGenerator<'_>>,
        expected_subscription_token: Option<&str>,
        idempotency: Option<(
            &str,
            &(dyn Fn(&RedeemResult) -> Option<serde_json::Value> + Send + Sync),
        )>,
        idempotency_now: u64,
    ) -> Result<RedeemResult, StoreError> {
        let verified = verify_claim(key, token)?;
        let order = verified.order();
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;

        if let Some(existing) = get_redemption_tx(&mut tx, order).await? {
            return finish_existing(
                tx,
                existing,
                target,
                &verified,
                generator,
                expected_subscription_token,
                idempotency,
                idempotency_now,
                now,
            )
            .await;
        }

        verified.verify_time(now)?;
        let product = sqlx::query(
            "SELECT access_group_id, quota_bytes, validity_seconds
             FROM voucher_products
             WHERE provider_id = $1 AND product_id = $2
             FOR SHARE",
        )
        .bind(i32::from(verified.provider_id))
        .bind(i32::from(verified.product_id))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(product) = product else {
            return Err(StoreError::VoucherProductUnmapped {
                provider_id: verified.provider_id,
                product_id: verified.product_id,
            });
        };
        let access_group_id: String = product.try_get("access_group_id")?;
        let product_quota_bytes: Option<i64> = product.try_get("quota_bytes")?;
        let product_quota_bytes = product_quota_bytes.map(u64_from_i64).transpose()?;
        let product_validity_seconds: Option<i64> = product.try_get("validity_seconds")?;
        let product_validity_seconds = product_validity_seconds.map(u64_from_i64).transpose()?;
        if verified.is_product_plan() && product_quota_bytes.is_none() {
            return Err(StoreError::VoucherProductPlanMissing {
                provider_id: verified.provider_id,
                product_id: verified.product_id,
            });
        }
        match access_groups::lock_access_group_tx(&mut tx, &access_group_id).await? {
            Some(true) => {}
            None => return Err(StoreError::Conflict("access group not found")),
            Some(false) => return Err(StoreError::Conflict("access group is disabled")),
        }
        access_groups::lock_access_group_scope_tx(&mut tx, &access_group_id, &[], &[]).await?;

        let (subscription_id, bootstrap, managed_by) = match target {
            RedeemTarget::Bootstrap | RedeemTarget::BootstrapFor(_) => {
                let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
                    .fetch_one(&mut *tx)
                    .await?;
                let managed_by = match target {
                    RedeemTarget::BootstrapFor(manager) => Some(manager),
                    _ => None,
                };
                (u64_from_i64(id)?, true, managed_by)
            }
            RedeemTarget::TopUp(id) => {
                let row = sqlx::query(
                    "SELECT access_group_id, subscription_token, billing_mode
                     FROM subscriptions WHERE id = $1 FOR UPDATE",
                )
                .bind(id_i64(id)?)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(row) = row else {
                    return Err(StoreError::NoSuchAccount(id));
                };
                let mode_value: String = row.try_get("billing_mode")?;
                if parse_billing_mode(&mode_value)? == crate::billing::BillingMode::Fixed {
                    return Err(StoreError::Conflict(
                        "fixed billing cannot stack voucher quotas; update quota #0 instead",
                    ));
                }
                let current_token: Option<String> = row.try_get("subscription_token")?;
                if let Some(expected) = expected_subscription_token
                    && current_token.as_deref() != Some(expected)
                {
                    return Err(StoreError::NoSuchAccount(id));
                }
                let existing_group: Option<String> = row.try_get("access_group_id")?;
                if let Some(existing) = &existing_group
                    && existing != &access_group_id
                {
                    return Err(StoreError::VoucherAccessGroupMismatch {
                        expected: access_group_id,
                        actual: existing_group,
                    });
                }
                (id, false, None)
            }
        };

        let inserted = sqlx::query(
            "INSERT INTO redemptions
                (provider_id, order_id, subscription_id, token_hash, redeemed_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (provider_id, order_id) DO NOTHING",
        )
        .bind(i32::from(verified.provider_id))
        .bind(i64::from(verified.order_id))
        .bind(id_i64(subscription_id)?)
        .bind(&verified.token_hash[..])
        .bind(now_i)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            // A concurrent writer won. Re-read in a new statement (read
            // committed sees the committed winner).
            let existing = get_redemption_tx(&mut tx, order)
                .await?
                .ok_or(StoreError::Corrupt("redemption disappeared"))?;
            return finish_existing(
                tx,
                existing,
                target,
                &verified,
                generator,
                expected_subscription_token,
                idempotency,
                idempotency_now,
                now,
            )
            .await;
        }

        let persisted = load_subscription_tx(&mut tx, subscription_id, true).await?;
        let (mut subscription, mut control_version) = match persisted {
            Some(item) => (item.subscription, item.control_version),
            None if bootstrap => (Subscription::new(subscription_id), 1),
            None => return Err(StoreError::NoSuchAccount(subscription_id)),
        };
        let effective = now.max(subscription.last_event_at());
        subscription.advance(effective, 0)?;
        let quota = match verified.legacy_quota {
            Some(legacy) => legacy.to_quota(effective)?,
            None => {
                let bytes = product_quota_bytes.ok_or(StoreError::VoucherProductPlanMissing {
                    provider_id: verified.provider_id,
                    product_id: verified.product_id,
                })?;
                Quota::from_product_plan(bytes, product_validity_seconds, effective)
            }
        };
        subscription.activate(quota, effective)?;
        control_version = control_version.saturating_add(1);

        let item = PersistedSubscription {
            id: subscription_id,
            next_event_at: next_event_at(&subscription)?,
            subscription,
            control_version,
        };
        upsert_subscription(&mut tx, &item, now_i, true).await?;
        let generated_token = format!("{}{}", crate::id::new(), crate::id::new());
        let subscription_token: String = sqlx::query_scalar(
            "UPDATE subscriptions
             SET access_group_id = $2,
                 subscription_token = COALESCE(subscription_token, $3),
                 updated_at = $4
             WHERE id = $1
             RETURNING subscription_token",
        )
        .bind(id_i64(subscription_id)?)
        .bind(&access_group_id)
        .bind(&generated_token)
        .bind(now_i)
        .fetch_one(&mut *tx)
        .await?;
        sync_subscription_access_group_tx(&mut tx, subscription_id, &access_group_id, effective)
            .await?;
        provision_access_group_tx(&mut tx, subscription_id, &access_group_id, now, generator)
            .await?;
        if let Some(manager) = managed_by {
            sqlx::query("UPDATE subscriptions SET managed_by = $2 WHERE id = $1")
                .bind(id_i64(subscription_id)?)
                .bind(id_i64(manager)?)
                .execute(&mut *tx)
                .await?;
        }
        let result = RedeemResult {
            outcome: if bootstrap {
                RedeemOutcome::Bootstrapped
            } else {
                RedeemOutcome::ToppedUp
            },
            subscription_id,
            subscription: item.subscription,
            control_version: item.control_version,
            access_group_id: Some(access_group_id),
            subscription_token: Some(subscription_token),
        };
        record_redeem_idempotency_tx(&mut tx, idempotency, &result, idempotency_now).await?;
        tx.commit().await?;
        Ok(result)
    }
    /// List redeemed voucher orders newest-first without returning tokens.
    pub async fn list_redemptions(
        &self,
        provider_id: Option<u16>,
        subscription_id: Option<u64>,
        managed_by: Option<u64>,
        cursor: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<RedemptionSummary>, Option<u64>), StoreError> {
        let limit = limit.clamp(1, 200);
        let provider = provider_id.map(i32::from);
        let subscription = subscription_id.map(id_i64).transpose()?;
        let manager = managed_by.map(id_i64).transpose()?;
        let before = cursor.map(id_i64).transpose()?;
        let rows = sqlx::query(
            "SELECT r.id, r.provider_id, r.order_id, r.subscription_id, r.redeemed_at
             FROM redemptions r
             LEFT JOIN subscriptions s ON s.id = r.subscription_id
             WHERE ($1::int IS NULL OR r.provider_id = $1)
               AND ($2::bigint IS NULL OR r.subscription_id = $2)
               AND ($3::bigint IS NULL OR s.managed_by = $3)
               AND ($4::bigint IS NULL OR r.id < $4)
             ORDER BY r.id DESC
             LIMIT $5",
        )
        .bind(provider)
        .bind(subscription)
        .bind(manager)
        .bind(before)
        .bind((limit + 1) as i64)
        .fetch_all(&self.pool)
        .await?;
        let mut redemptions = Vec::with_capacity(rows.len().min(limit));
        for row in &rows {
            let provider_id: i32 = row.try_get("provider_id")?;
            let order_id: i64 = row.try_get("order_id")?;
            redemptions.push(RedemptionSummary {
                id: u64_from_i64(row.try_get("id")?)?,
                provider_id: u16::try_from(provider_id)
                    .map_err(|_| StoreError::Corrupt("redemption provider out of range"))?,
                order_id: u32::try_from(order_id)
                    .map_err(|_| StoreError::Corrupt("redemption order out of range"))?,
                subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
                redeemed_at: u64_from_i64(row.try_get("redeemed_at")?)?,
            });
        }
        let next_cursor = if redemptions.len() > limit {
            redemptions.truncate(limit);
            redemptions.last().map(|redemption| redemption.id)
        } else {
            None
        };
        Ok((redemptions, next_cursor))
    }

    pub async fn get_redemption(
        &self,
        provider_id: u16,
        order_id: u32,
    ) -> Result<Option<RedemptionRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT provider_id, order_id, subscription_id, token, token_hash, redeemed_at
             FROM redemptions WHERE provider_id = $1 AND order_id = $2",
        )
        .bind(i32::from(provider_id))
        .bind(i64::from(order_id))
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_redemption).transpose()
    }
}

fn default_credentials(
    protocol: &str,
    settings: &serde_json::Value,
    used: &[serde_json::Value],
    existing_private: Option<&str>,
) -> CredentialOutcome {
    if protocol == "openvpn" {
        return CredentialOutcome::NotNeeded;
    }
    crate::panel::provision::generate_outcome(protocol, settings, used, existing_private)
}

/// Provision credentials and a default route for an Access Group inside the
/// caller's transaction. Existing users and routes are left untouched, so the
/// helper is safe for replays and repairs.
pub(super) async fn record_redeem_idempotency_tx(
    tx: &mut Transaction<'_, Postgres>,
    idempotency: Option<(
        &str,
        &(dyn Fn(&RedeemResult) -> Option<serde_json::Value> + Send + Sync),
    )>,
    result: &RedeemResult,
    now: u64,
) -> Result<(), StoreError> {
    let Some((key, response)) = idempotency else {
        return Ok(());
    };
    let Some(body) = response(result) else {
        return Ok(());
    };
    super::journal::complete_idempotent_tx(tx, key, "completed", 200, Some(&body), None, None, now)
        .await
}

pub(super) async fn provision_access_group_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    access_group_id: &str,
    now: u64,
    generator: Option<&CredentialGenerator<'_>>,
) -> Result<(), StoreError> {
    // Serialize credential allocation with other subscriptions using the same
    // Access Group/inbounds. Locking the group first and inbounds in id order
    // gives every provisioning path the same lock order.
    match super::access_groups::lock_access_group_tx(tx, access_group_id).await? {
        Some(true) => {}
        _ => return Err(StoreError::Conflict("access group is disabled")),
    }
    let inbounds = sqlx::query(
        "SELECT i.id, i.protocol, i.settings
         FROM access_group_inbounds agi
         JOIN inbounds i ON i.id = agi.inbound_id
         WHERE agi.access_group_id = $1
         ORDER BY i.id
         FOR UPDATE OF i",
    )
    .bind(access_group_id)
    .fetch_all(&mut **tx)
    .await?;
    let mut wireguard_private: Option<String> = sqlx::query_scalar(
        "SELECT iu.credentials->>'private_key'
         FROM inbound_users iu
         JOIN inbounds i ON i.id = iu.inbound_id
         WHERE iu.subscription_id = $1
           AND i.protocol IN ('wireguard', 'amneziawg')
           AND iu.credentials ? 'private_key'
         ORDER BY iu.inbound_id
         LIMIT 1",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_optional(&mut **tx)
    .await?;
    let mut inserted_inbounds = Vec::new();
    for row in inbounds {
        let inbound_id: String = row.try_get("id")?;
        let protocol: String = row.try_get("protocol")?;
        let settings: serde_json::Value = row.try_get("settings")?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM inbound_users
                WHERE inbound_id = $1 AND subscription_id = $2
             )",
        )
        .bind(&inbound_id)
        .bind(id_i64(subscription_id)?)
        .fetch_one(&mut **tx)
        .await?;
        if exists {
            continue;
        }
        let used: Vec<serde_json::Value> =
            sqlx::query_scalar("SELECT credentials FROM inbound_users WHERE inbound_id = $1")
                .bind(&inbound_id)
                .fetch_all(&mut **tx)
                .await?;
        let generated = match generator {
            Some(generator) => generator(
                subscription_id,
                &protocol,
                &settings,
                &used,
                wireguard_private.as_deref(),
            ),
            None => default_credentials(&protocol, &settings, &used, wireguard_private.as_deref()),
        };
        let credentials = match generated {
            CredentialOutcome::Generated(credentials) => credentials,
            CredentialOutcome::NotNeeded => continue,
            CredentialOutcome::Failed(reason) => {
                return Err(StoreError::Provisioning(reason));
            }
        };
        if let Some(private) = credentials
            .get("private_key")
            .and_then(serde_json::Value::as_str)
        {
            wireguard_private = Some(private.to_owned());
        }
        let inserted = sqlx::query(
            "INSERT INTO inbound_users
                (inbound_id, subscription_id, credentials, enabled, provisioned_by)
             VALUES ($1, $2, $3, TRUE, $4)
             ON CONFLICT (inbound_id, subscription_id) DO NOTHING",
        )
        .bind(&inbound_id)
        .bind(id_i64(subscription_id)?)
        .bind(&credentials)
        .bind(access_group_id)
        .execute(&mut **tx)
        .await?
        .rows_affected()
            > 0;
        if inserted {
            inserted_inbounds.push(inbound_id);
        }
    }
    for inbound_id in inserted_inbounds {
        super::bump_inbound(tx, &inbound_id, now).await?;
    }

    let has_route: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM subscription_routes WHERE subscription_id = $1)",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_one(&mut **tx)
    .await?;
    if !has_route {
        let outbound_id: Option<String> = sqlx::query_scalar(
            "SELECT ago.outbound_id
             FROM access_group_outbounds ago
             JOIN outbounds o ON o.id = ago.outbound_id AND o.enabled
             WHERE ago.access_group_id = $1
             ORDER BY ago.outbound_id
             LIMIT 1",
        )
        .bind(access_group_id)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(outbound_id) = outbound_id {
            sqlx::query(
                "INSERT INTO subscription_routes
                    (subscription_id, inbound_id, outbound_id, updated_at)
                 VALUES ($1, '', $2, $3)
                 ON CONFLICT (subscription_id, inbound_id) DO NOTHING",
            )
            .bind(id_i64(subscription_id)?)
            .bind(outbound_id)
            .bind(now_i64(now)?)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}
