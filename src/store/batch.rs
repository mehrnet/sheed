//! Atomic bulk subscription operations.
//!
//! Every method in this module runs in one Postgres transaction. A partial
//! failure rolls the whole batch back, including template, quota, credential,
//! route, and notification side effects.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::redemption;
use super::templates::{load_template_for_apply_tx, template_access_lists_tx};
use super::*;

#[derive(Debug, Clone)]
pub struct NewSubscriptionInput {
    pub name: Option<String>,
    pub billing_mode: crate::billing::BillingMode,
}

#[derive(Debug, Clone)]
pub struct CreatedSubscription {
    pub subscription_id: u64,
    pub name: Option<String>,
    pub billing_mode: crate::billing::BillingMode,
}

#[derive(Debug, Clone)]
pub struct BatchTemplateEntry {
    pub subscription_id: u64,
    /// Two ULIDs give roughly 260 bits of entropy for the public URL.
    pub token: String,
    /// Credentials to insert, keyed by inbound id. Existing rows are left alone.
    pub credentials: Vec<(String, Value)>,
}

#[derive(Debug, Clone)]
pub struct BatchTemplateResult {
    pub subscription_id: u64,
    pub access_group_id: String,
    pub token: String,
    pub quota_id: Option<u64>,
    pub control_version: i64,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
}

impl PgStore {
    /// Create up to 1000 subscriptions in one transaction. The creating admin
    /// owns every new row.
    pub async fn batch_create_subscriptions(
        &self,
        manager_id: u64,
        inputs: &[NewSubscriptionInput],
        now: u64,
    ) -> Result<Vec<CreatedSubscription>, StoreError> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        let mut created = Vec::with_capacity(inputs.len());
        for input in inputs {
            let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
                .fetch_one(&mut *tx)
                .await?;
            let id = u64_from_i64(id)?;
            let subscription = Subscription::new(id);
            insert_subscription_tx(
                &mut tx,
                &subscription,
                input.name.as_deref(),
                id,
                input.billing_mode,
                Some(manager_id),
                1,
                now,
            )
            .await?;
            created.push(CreatedSubscription {
                subscription_id: id,
                name: input.name.clone(),
                billing_mode: input.billing_mode,
            });
        }
        tx.commit().await?;
        Ok(created)
    }

    /// Atomically insert a subscription with its owning admin and, when given,
    /// apply a provisioning template in the same transaction. A failure in
    /// template validation, credential generation, or assignment writes rolls
    /// the subscription row back as well.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_subscription_with_template(
        &self,
        subscription: &Subscription,
        name: Option<&str>,
        user_id: u64,
        billing_mode: crate::billing::BillingMode,
        manager_id: u64,
        control_version: i64,
        template_id: Option<&str>,
        token: Option<&str>,
        now: u64,
        generator: Option<&redemption::CredentialGenerator<'_>>,
    ) -> Result<Option<super::AppliedTemplate>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let template = match template_id {
            Some(template_id) => Some(load_template_for_apply_tx(&mut tx, template_id, now).await?),
            None => None,
        };
        let mut applied = None;
        if let Some(template) = template {
            let access_group_id = template.access_group_id.clone();
            match super::access_groups::lock_access_group_tx(&mut tx, &access_group_id).await? {
                Some(true) => {}
                _ => return Err(StoreError::Conflict("access group is disabled")),
            }
            super::access_groups::lock_access_group_scope_tx(&mut tx, &access_group_id, &[], &[])
                .await?;
            insert_subscription_tx(
                &mut tx,
                subscription,
                name,
                user_id,
                billing_mode,
                Some(manager_id),
                control_version,
                now,
            )
            .await?;
            applied = Some(
                super::access::apply_template_body_tx(
                    &mut tx,
                    subscription.id(),
                    &access_group_id,
                    template.quota_terms,
                    token.unwrap_or_default(),
                    now,
                    generator,
                )
                .await?,
            );
        } else {
            insert_subscription_tx(
                &mut tx,
                subscription,
                name,
                user_id,
                billing_mode,
                Some(manager_id),
                control_version,
                now,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(applied)
    }

    /// Delete subscriptions and every row that depends on them in one
    /// transaction. Voucher redemption history is intentionally retained so a
    /// deleted account cannot make its voucher reusable.
    pub async fn batch_delete_subscriptions(
        &self,
        subscription_ids: &[u64],
        now: u64,
    ) -> Result<Vec<u64>, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut tx = self.pool.begin().await?;
        let inbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT inbound_id FROM inbound_users
             WHERE subscription_id = ANY($1) ORDER BY inbound_id",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        guards::lock_inbounds_update_tx(&mut tx, &inbound_ids).await?;
        let rows =
            sqlx::query("SELECT id FROM subscriptions WHERE id = ANY($1) ORDER BY id FOR UPDATE")
                .bind(&sql_ids)
                .fetch_all(&mut *tx)
                .await?;
        ensure_all_present(&ids, &rows)?;

        let node_ids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT node_id FROM assignments WHERE subscription_id = ANY($1)",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        let redemptions: i64 =
            sqlx::query_scalar("SELECT count(*) FROM redemptions WHERE subscription_id = ANY($1)")
                .bind(&sql_ids)
                .fetch_one(&mut *tx)
                .await?;
        if redemptions > 0 {
            return Err(StoreError::Conflict(
                "cannot delete users with voucher redemption history",
            ));
        }

        sqlx::query("DELETE FROM notifications WHERE subscription_id = ANY($1)")
            .bind(&sql_ids)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM subscriptions WHERE id = ANY($1)")
            .bind(&sql_ids)
            .execute(&mut *tx)
            .await?;

        for inbound_id in &inbound_ids {
            bump_inbound(&mut tx, inbound_id, now).await?;
        }
        for node_id in &node_ids {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, node_id).await?;
        }
        tx.commit().await?;
        Ok(ids)
    }

    /// Apply one provisioning template to many subscriptions in one
    /// transaction with caller-supplied precomputed credentials (legacy path).
    pub async fn batch_apply_provisioning_template(
        &self,
        template_id: &str,
        entries: &[BatchTemplateEntry],
        now: u64,
    ) -> Result<Vec<BatchTemplateResult>, StoreError> {
        self.batch_apply_provisioning_template_with_generator(template_id, entries, now, None)
            .await
    }

    /// Apply one provisioning template to many subscriptions in one
    /// transaction, generating missing credentials inside that transaction
    /// under the Access Group and inbound row locks.
    pub async fn batch_apply_provisioning_template_with_generator(
        &self,
        template_id: &str,
        entries: &[BatchTemplateEntry],
        now: u64,
        generator: Option<&redemption::CredentialGenerator<'_>>,
    ) -> Result<Vec<BatchTemplateResult>, StoreError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = entries
            .iter()
            .map(|entry| entry.subscription_id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != entries.len() {
            return Err(StoreError::Conflict(
                "a subscription appears more than once in the batch",
            ));
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;

        let mut tx = self.pool.begin().await?;
        let template = load_template_for_apply_tx(&mut tx, template_id, now).await?;
        let access_group_id = template.access_group_id;
        let quota_terms = template.quota_terms;
        match super::access_groups::lock_access_group_tx(&mut tx, &access_group_id).await? {
            Some(true) => {}
            _ => return Err(StoreError::Conflict("access group is disabled")),
        }
        let (inbound_ids, outbound_ids) =
            template_access_lists_tx(&mut tx, &access_group_id).await?;
        super::access_groups::lock_access_group_scope_tx(&mut tx, &access_group_id, &[], &ids)
            .await?;

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at, access_group_id, billing_mode
             FROM subscriptions WHERE id = ANY($1)
             ORDER BY id FOR UPDATE",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        ensure_all_present(&ids, &rows)?;
        let mut subscriptions = BTreeMap::new();
        let mut existing_groups = BTreeMap::new();
        let mut billing_modes = BTreeMap::new();
        for row in &rows {
            let item = decode_subscription(row)?;
            let mode = row.try_get::<String, _>("billing_mode")?;
            billing_modes.insert(item.id, parse_billing_mode(&mode)?);
            existing_groups.insert(
                item.id,
                row.try_get::<Option<String>, _>("access_group_id")?,
            );
            subscriptions.insert(item.id, item);
        }

        let mut inserted_inbounds = BTreeSet::new();
        let mut results = Vec::with_capacity(entries.len());
        for entry in entries {
            let existing_group = existing_groups
                .get(&entry.subscription_id)
                .ok_or(StoreError::UnknownSubscription(entry.subscription_id))?;
            if let Some(existing) = existing_group
                && existing != &access_group_id
            {
                return Err(StoreError::Conflict(
                    "subscription already has a different access group",
                ));
            }
            let item = subscriptions
                .get_mut(&entry.subscription_id)
                .ok_or(StoreError::UnknownSubscription(entry.subscription_id))?;
            let effective = now.max(item.subscription.last_event_at());
            let quota_id = if let Some(terms) = &quota_terms {
                if billing_modes.get(&entry.subscription_id)
                    == Some(&crate::billing::BillingMode::Fixed)
                    && !item.subscription.quotas().is_empty()
                {
                    return Err(crate::billing::BillingError::FixedBillingNoStacking.into());
                }
                let quota_id = item.subscription.activate(*terms, effective)?;
                item.control_version = item.control_version.saturating_add(1);
                item.next_event_at = next_event_at(&item.subscription)?;
                upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
                Some(quota_id)
            } else {
                None
            };

            let token: String = sqlx::query_scalar(
                "UPDATE subscriptions
                 SET access_group_id = $2,
                     subscription_token = COALESCE(subscription_token, $3),
                     updated_at = $4
                 WHERE id = $1
                 RETURNING subscription_token",
            )
            .bind(id_i64(entry.subscription_id)?)
            .bind(&access_group_id)
            .bind(&entry.token)
            .bind(now_i64(now)?)
            .fetch_one(&mut *tx)
            .await?;
            sync_subscription_access_group_tx(
                &mut tx,
                entry.subscription_id,
                &access_group_id,
                now,
            )
            .await?;

            if let Some(generator) = generator {
                redemption::provision_access_group_tx(
                    &mut tx,
                    entry.subscription_id,
                    &access_group_id,
                    now,
                    Some(generator),
                )
                .await?;
            } else {
                for (inbound_id, credentials) in &entry.credentials {
                    let inserted = sqlx::query(
                        "INSERT INTO inbound_users
                            (inbound_id, subscription_id, credentials, enabled, provisioned_by)
                         VALUES ($1, $2, $3, TRUE, $4)
                         ON CONFLICT (inbound_id, subscription_id) DO NOTHING",
                    )
                    .bind(inbound_id)
                    .bind(id_i64(entry.subscription_id)?)
                    .bind(credentials)
                    .bind(&access_group_id)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                        > 0;
                    if inserted {
                        inserted_inbounds.insert(inbound_id.clone());
                    }
                }

                if let Some(outbound_id) = outbound_ids.first() {
                    let has_route: bool = sqlx::query_scalar(
                        "SELECT EXISTS(
                            SELECT 1 FROM subscription_routes WHERE subscription_id = $1
                         )",
                    )
                    .bind(id_i64(entry.subscription_id)?)
                    .fetch_one(&mut *tx)
                    .await?;
                    if !has_route {
                        sqlx::query(
                            "INSERT INTO subscription_routes
                                (subscription_id, inbound_id, outbound_id, updated_at)
                             VALUES ($1, '', $2, $3)
                             ON CONFLICT DO NOTHING",
                        )
                        .bind(id_i64(entry.subscription_id)?)
                        .bind(outbound_id)
                        .bind(now_i64(now)?)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }
            notify_subscription_nodes(&mut tx, entry.subscription_id).await?;

            results.push(BatchTemplateResult {
                subscription_id: entry.subscription_id,
                access_group_id: access_group_id.clone(),
                token,
                quota_id,
                control_version: item.control_version,
                inbound_ids: inbound_ids.clone(),
                outbound_ids: outbound_ids.clone(),
            });
        }
        for inbound_id in &inserted_inbounds {
            bump_inbound(&mut tx, inbound_id, now).await?;
        }
        tx.commit().await?;
        Ok(results)
    }

    /// Subscription ids that already have a user row on an inbound.
    pub async fn inbound_user_subscription_ids(
        &self,
        inbound_id: &str,
    ) -> Result<BTreeSet<u64>, StoreError> {
        let rows: Vec<i64> =
            sqlx::query_scalar("SELECT subscription_id FROM inbound_users WHERE inbound_id = $1")
                .bind(inbound_id)
                .fetch_all(&self.pool)
                .await?;
        rows.into_iter().map(u64_from_i64).collect()
    }

    /// One existing WireGuard/AmneziaWG private key per subscription, used so a
    /// single client config can hold every peer.
    pub async fn subscription_wireguard_privates(
        &self,
        subscription_ids: &[u64],
    ) -> Result<BTreeMap<u64, String>, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT iu.subscription_id, iu.credentials
             FROM inbound_users iu
             JOIN inbounds i ON i.id = iu.inbound_id
             WHERE iu.subscription_id = ANY($1)
               AND i.protocol IN ('wireguard', 'amneziawg')
               AND iu.credentials ? 'private_key'
             ORDER BY iu.subscription_id",
        )
        .bind(&sql_ids)
        .fetch_all(&self.pool)
        .await?;
        let mut out = BTreeMap::new();
        for row in rows {
            let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
            if out.contains_key(&subscription_id) {
                continue;
            }
            let credentials: Value = row.try_get("credentials")?;
            if let Some(private) = credentials.get("private_key").and_then(Value::as_str) {
                out.insert(subscription_id, private.to_owned());
            }
        }
        Ok(out)
    }
}

fn ensure_all_present(ids: &[u64], rows: &[PgRow]) -> Result<(), StoreError> {
    let existing: BTreeSet<u64> = rows
        .iter()
        .map(|row| u64_from_i64(row.get::<i64, _>("id")))
        .collect::<Result<_, _>>()?;
    if let Some(missing) = ids.iter().find(|id| !existing.contains(id)) {
        return Err(StoreError::UnknownSubscription(*missing));
    }
    Ok(())
}

async fn insert_subscription_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription: &Subscription,
    name: Option<&str>,
    user_id: u64,
    billing_mode: crate::billing::BillingMode,
    manager_id: Option<u64>,
    control_version: i64,
    now: u64,
) -> Result<(), StoreError> {
    let blob = postcard::to_stdvec(&subscription.snapshot())?;
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, name, billing_mode, managed_by, control_version, state,
             next_event_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id_i64(subscription.id())?)
    .bind(id_i64(user_id)?)
    .bind(name)
    .bind(billing_mode.as_str())
    .bind(manager_id.map(id_i64).transpose()?)
    .bind(control_version)
    .bind(blob)
    .bind(next_event_at(subscription)?)
    .bind(now_i64(now)?)
    .execute(&mut **tx)
    .await
    .map_err(map_conflict("subscription already exists"))?;
    Ok(())
}
