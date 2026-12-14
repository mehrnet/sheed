//! Atomic bulk subscription operations.
//!
//! Every method in this module runs in one Postgres transaction. A partial
//! failure rolls the whole batch back, including package, quota, credential,
//! route, and notification side effects.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sheed_billing::{Amount, Quota};

use super::*;

#[derive(Debug, Clone)]
pub struct NewSubscriptionInput {
    pub name: Option<String>,
    pub balance_centi: u64,
}

#[derive(Debug, Clone)]
pub struct CreatedSubscription {
    pub subscription_id: u64,
    pub name: Option<String>,
    pub balance_centi: u64,
}

#[derive(Debug, Clone)]
pub struct BatchPackageEntry {
    pub subscription_id: u64,
    /// Two ULIDs give roughly 260 bits of entropy for the public URL.
    pub token: String,
    /// Credentials to insert, keyed by inbound id. Existing rows are left alone.
    pub credentials: Vec<(String, Value)>,
}

#[derive(Debug, Clone)]
pub struct BatchPackageResult {
    pub subscription_id: u64,
    pub package_id: String,
    pub token: String,
    pub quota_id: Option<u64>,
    pub control_version: i64,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RevokedPackage {
    pub package_id: String,
    pub subscription_id: u64,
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
            let subscription = Subscription::with_balance(id, input.balance_centi);
            insert_subscription_tx(
                &mut tx,
                &subscription,
                input.name.as_deref(),
                id,
                Some(manager_id),
                1,
                now,
            )
            .await?;
            created.push(CreatedSubscription {
                subscription_id: id,
                name: input.name.clone(),
                balance_centi: input.balance_centi,
            });
        }
        tx.commit().await?;
        Ok(created)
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
        let rows = sqlx::query("SELECT id FROM subscriptions WHERE id = ANY($1) FOR UPDATE")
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
        let inbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT inbound_id FROM inbound_users WHERE subscription_id = ANY($1)",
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

    /// Issue one user template to many subscriptions in one transaction. The
    /// caller supplies generated credentials; this method owns package, quota,
    /// access, route, and node-notification side effects.
    pub async fn batch_add_packages(
        &self,
        template_id: &str,
        entries: &[BatchPackageEntry],
        now: u64,
    ) -> Result<Vec<BatchPackageResult>, StoreError> {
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
        let template = sqlx::query(
            "SELECT quota_gb, duration_h, device_limit, burnable
             FROM user_templates WHERE template_id = $1",
        )
        .bind(template_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::Conflict("user template not found"))?;
        let quota_gb: i64 = template.try_get("quota_gb")?;
        let duration_h: i32 = template.try_get("duration_h")?;
        let device_limit: i32 = template.try_get("device_limit")?;
        let burnable: bool = template.try_get("burnable")?;
        let inbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT inbound_id FROM user_template_inbounds
             WHERE template_id = $1 ORDER BY inbound_id",
        )
        .bind(template_id)
        .fetch_all(&mut *tx)
        .await?;
        let outbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT outbound_id FROM user_template_outbounds
             WHERE template_id = $1 ORDER BY outbound_id",
        )
        .bind(template_id)
        .fetch_all(&mut *tx)
        .await?;

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at
             FROM subscriptions WHERE id = ANY($1)
             ORDER BY id FOR UPDATE",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        ensure_all_present(&ids, &rows)?;
        let mut subscriptions = BTreeMap::new();
        for row in &rows {
            let item = decode_subscription(row)?;
            subscriptions.insert(item.id, item);
        }

        let quota_terms = if quota_gb > 0 {
            let gb = u32::try_from(quota_gb)
                .map_err(|_| StoreError::Corrupt("template quota is too large"))?;
            let duration_h = if duration_h == 0 {
                720
            } else {
                u16::try_from(duration_h)
                    .map_err(|_| StoreError::Corrupt("template duration is too large"))?
            };
            Some(Quota {
                amount: Amount::Quota { gb },
                schedule: None,
                duration_h,
                device_limit: u8::try_from(device_limit)
                    .map_err(|_| StoreError::Corrupt("template device limit is too large"))?,
                priority: 0,
                burnable,
            })
        } else {
            None
        };

        let mut inserted_inbounds = BTreeSet::new();
        let mut results = Vec::with_capacity(entries.len());
        for entry in entries {
            let item = subscriptions
                .get_mut(&entry.subscription_id)
                .ok_or(StoreError::UnknownSubscription(entry.subscription_id))?;
            let effective = now.max(item.subscription.last_event_at());
            let quota_id = if let Some(terms) = &quota_terms {
                let quota_id = item.subscription.activate(terms.clone(), effective)?;
                item.control_version = item.control_version.saturating_add(1);
                item.next_event_at = next_event_at(&item.subscription)?;
                upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
                Some(quota_id)
            } else {
                None
            };

            let package_id = sheed_id::new().to_string();
            let row = sqlx::query(
                "INSERT INTO packages
                    (package_id, subscription_id, template_id, name, description,
                     quota_gb, duration_h, device_limit, burnable, token, created_at)
                 SELECT $1, $2, t.template_id, t.name, t.description,
                        t.quota_gb, t.duration_h, t.device_limit, t.burnable, $4, $5
                 FROM user_templates t
                 WHERE t.template_id = $3
                 ON CONFLICT (subscription_id, template_id) DO UPDATE SET
                    token = EXCLUDED.token,
                    revoked = FALSE,
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    quota_gb = EXCLUDED.quota_gb,
                    duration_h = EXCLUDED.duration_h,
                    device_limit = EXCLUDED.device_limit,
                    burnable = EXCLUDED.burnable
                 RETURNING package_id",
            )
            .bind(&package_id)
            .bind(id_i64(entry.subscription_id)?)
            .bind(template_id)
            .bind(&entry.token)
            .bind(now_i64(now)?)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::Conflict("user template not found"))?;
            let package_id: String = row.try_get("package_id")?;

            sqlx::query("DELETE FROM package_inbounds WHERE package_id = $1")
                .bind(&package_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO package_inbounds (package_id, inbound_id)
                 SELECT $1, inbound_id FROM user_template_inbounds
                 WHERE template_id = $2 ON CONFLICT DO NOTHING",
            )
            .bind(&package_id)
            .bind(template_id)
            .execute(&mut *tx)
            .await?;
            // Auto-assign the nodes that serve this package's inbounds. This
            // mirrors single-package creation and keeps multi-package access
            // additive instead of replacing manual assignments.
            sqlx::query(
                "INSERT INTO assignments (node_id, subscription_id)
                 SELECT DISTINCT n.id, $1
                 FROM inbound_nodes inb
                 JOIN nodes n ON n.id = inb.node_id AND n.revoked = FALSE
                 WHERE inb.inbound_id = ANY($2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id_i64(entry.subscription_id)?)
            .bind(&inbound_ids)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM package_outbounds WHERE package_id = $1")
                .bind(&package_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO package_outbounds (package_id, outbound_id)
                 SELECT $1, outbound_id FROM user_template_outbounds
                 WHERE template_id = $2 ON CONFLICT DO NOTHING",
            )
            .bind(&package_id)
            .bind(template_id)
            .execute(&mut *tx)
            .await?;
            if let Some(quota_id) = quota_id {
                sqlx::query(
                    "INSERT INTO quota_packages (subscription_id, quota_id, package_id)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (subscription_id, quota_id) DO UPDATE SET
                        package_id = EXCLUDED.package_id",
                )
                .bind(id_i64(entry.subscription_id)?)
                .bind(id_i64(quota_id)?)
                .bind(&package_id)
                .execute(&mut *tx)
                .await?;
            }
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
                .bind(&package_id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                    > 0;
                if inserted {
                    inserted_inbounds.insert(inbound_id.clone());
                }
            }

            prune_subscription_routes(&mut tx, entry.subscription_id).await?;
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
            notify_subscription_nodes(&mut tx, entry.subscription_id).await?;

            results.push(BatchPackageResult {
                subscription_id: entry.subscription_id,
                package_id,
                token: entry.token.clone(),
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

    /// Revoke the package issued from one template for many subscriptions in
    /// one transaction, including credentials no longer used by any package or
    /// explicit access binding.
    pub async fn batch_revoke_packages_for_template(
        &self,
        subscription_ids: &[u64],
        template_id: &str,
        now: u64,
    ) -> Result<Vec<RevokedPackage>, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query("SELECT id FROM subscriptions WHERE id = ANY($1) FOR UPDATE")
            .bind(&sql_ids)
            .fetch_all(&mut *tx)
            .await?;
        ensure_all_present(&ids, &rows)?;

        let package_rows = sqlx::query(
            "SELECT package_id, subscription_id FROM packages
             WHERE subscription_id = ANY($1) AND template_id = $2 AND revoked = FALSE
             ORDER BY package_id FOR UPDATE",
        )
        .bind(&sql_ids)
        .bind(template_id)
        .fetch_all(&mut *tx)
        .await?;
        let mut revoked = Vec::with_capacity(package_rows.len());
        let mut affected = BTreeSet::new();
        for row in &package_rows {
            let package_id: String = row.try_get("package_id")?;
            let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
            sqlx::query("UPDATE packages SET revoked = TRUE WHERE package_id = $1")
                .bind(&package_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM package_inbounds WHERE package_id = $1")
                .bind(&package_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM package_outbounds WHERE package_id = $1")
                .bind(&package_id)
                .execute(&mut *tx)
                .await?;
            affected.insert(subscription_id);
            revoked.push(RevokedPackage {
                package_id,
                subscription_id,
            });
        }
        for subscription_id in affected {
            prune_subscription_routes(&mut tx, subscription_id).await?;
            prune_package_inbound_users_tx(&mut tx, subscription_id, now).await?;
            notify_subscription_nodes(&mut tx, subscription_id).await?;
        }
        tx.commit().await?;
        Ok(revoked)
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
    manager_id: Option<u64>,
    control_version: i64,
    now: u64,
) -> Result<(), StoreError> {
    let blob = postcard::to_stdvec(&subscription.snapshot())?;
    sqlx::query(
        "INSERT INTO subscriptions
            (id, user_id, name, managed_by, control_version, state, next_event_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id_i64(subscription.id())?)
    .bind(id_i64(user_id)?)
    .bind(name)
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

/// Drop package-provisioned inbound users that no active package or explicit
/// access binding needs anymore, and bump each affected inbound once.
async fn prune_package_inbound_users_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    now: u64,
) -> Result<(), StoreError> {
    let rows = sqlx::query(
        "DELETE FROM inbound_users iu
         WHERE iu.subscription_id = $1
           AND iu.provisioned_by IS NOT NULL
           AND NOT EXISTS (
             SELECT 1 FROM subscription_inbounds si
             WHERE si.subscription_id = $1 AND si.inbound_id = iu.inbound_id
             UNION ALL
             SELECT 1 FROM packages p
             JOIN package_inbounds pi ON pi.package_id = p.package_id
             WHERE p.subscription_id = $1
               AND p.revoked = FALSE
               AND pi.inbound_id = iu.inbound_id
           )
         RETURNING iu.inbound_id",
    )
    .bind(id_i64(subscription_id)?)
    .fetch_all(&mut **tx)
    .await?;
    let mut inbound_ids = BTreeSet::new();
    for row in rows {
        inbound_ids.insert(row.try_get::<String, _>("inbound_id")?);
    }
    for inbound_id in inbound_ids {
        bump_inbound(tx, &inbound_id, now).await?;
    }
    Ok(())
}
