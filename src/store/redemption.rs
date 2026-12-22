//! Redemption store methods.

use super::*;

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
        let verified = verify_claim(key, token)?;
        let order = verified.order();
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;

        if let Some(existing) = get_redemption_tx(&mut tx, order).await? {
            return finish_existing(tx, existing, target, &verified).await;
        }

        verified.verify_time(now)?;
        let product = sqlx::query(
            "SELECT vp.access_group_id, COALESCE(ag.enabled, FALSE) AS access_group_enabled
             FROM voucher_products vp
             LEFT JOIN access_groups ag ON ag.access_group_id = vp.access_group_id
             WHERE vp.provider_id = $1 AND vp.product_id = $2",
        )
        .bind(i32::from(verified.provider_id))
        .bind(i32::from(verified.product_id))
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::VoucherProductUnmapped {
            provider_id: verified.provider_id,
            product_id: verified.product_id,
        })?;
        let access_group_id: String = product.try_get("access_group_id")?;
        let access_group_enabled: bool = product.try_get("access_group_enabled")?;
        if !access_group_enabled {
            return Err(StoreError::Conflict("access group is disabled"));
        }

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
                    "SELECT access_group_id FROM subscriptions WHERE id = $1 FOR UPDATE",
                )
                .bind(id_i64(id)?)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(row) = row else {
                    return Err(StoreError::NoSuchAccount(id));
                };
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

        let token_bytes = verified.token;
        let inserted = sqlx::query(
            "INSERT INTO redemptions
                (provider_id, order_id, subscription_id, token, redeemed_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (provider_id, order_id) DO NOTHING",
        )
        .bind(i32::from(verified.provider_id))
        .bind(i64::from(verified.order_id))
        .bind(id_i64(subscription_id)?)
        .bind(&token_bytes[..])
        .bind(now_i)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            // A concurrent writer won. Re-read in a new statement (read
            // committed sees the committed winner).
            let existing = get_redemption_tx(&mut tx, order)
                .await?
                .ok_or(StoreError::Corrupt("redemption disappeared"))?;
            return finish_existing(tx, existing, target, &verified).await;
        }

        let persisted = load_subscription_tx(&mut tx, subscription_id, true).await?;
        let (mut subscription, mut control_version) = match persisted {
            Some(item) => (item.subscription, item.control_version),
            None if bootstrap => (Subscription::new(subscription_id), 1),
            None => return Err(StoreError::NoSuchAccount(subscription_id)),
        };
        let effective = now.max(subscription.last_event_at());
        subscription.advance(effective, 0)?;
        subscription.activate(verified.quota, effective)?;
        control_version = control_version.saturating_add(1);

        let item = PersistedSubscription {
            id: subscription_id,
            next_event_at: next_event_at(&subscription)?,
            subscription,
            control_version,
        };
        upsert_subscription(&mut tx, &item, now_i, true).await?;
        let token = format!("{}{}", crate::id::new(), crate::id::new());
        sqlx::query(
            "UPDATE subscriptions
             SET access_group_id = $2,
                 subscription_token = COALESCE(subscription_token, $3),
                 updated_at = $4
             WHERE id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .bind(&access_group_id)
        .bind(&token)
        .bind(now_i)
        .execute(&mut *tx)
        .await?;
        sync_subscription_access_group_tx(&mut tx, subscription_id, &access_group_id, effective)
            .await?;
        if let Some(manager) = managed_by {
            sqlx::query("UPDATE subscriptions SET managed_by = $2 WHERE id = $1")
                .bind(id_i64(subscription_id)?)
                .bind(id_i64(manager)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        Ok(RedeemResult {
            outcome: if bootstrap {
                RedeemOutcome::Bootstrapped
            } else {
                RedeemOutcome::ToppedUp
            },
            subscription_id,
            subscription: item.subscription,
            control_version: item.control_version,
        })
    }
    pub async fn get_redemption(
        &self,
        provider_id: u16,
        order_id: u32,
    ) -> Result<Option<RedemptionRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT provider_id, order_id, subscription_id, token, redeemed_at
             FROM redemptions WHERE provider_id = $1 AND order_id = $2",
        )
        .bind(i32::from(provider_id))
        .bind(i64::from(order_id))
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_redemption).transpose()
    }
}
