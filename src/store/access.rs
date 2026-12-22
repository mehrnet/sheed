//! Subscription access and route store methods.

use super::*;

#[derive(Debug, Clone)]
pub struct AppliedTemplate {
    pub subscription_id: u64,
    pub access_group_id: String,
    pub subscription_token: String,
    pub quota_id: Option<u64>,
    pub control_version: i64,
    pub inbound_ids: Vec<String>,
    pub outbound_ids: Vec<String>,
}

impl PgStore {
    /// Replace the subscription's single Access Group. The public token is
    /// preserved; when it is missing, `token` seeds the first token.
    pub async fn set_subscription_access_group(
        &self,
        subscription_id: u64,
        access_group_id: &str,
        token: Option<&str>,
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let mut tx = self.pool.begin().await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id = $1 FOR UPDATE)",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(StoreError::UnknownSubscription(subscription_id));
        }
        let group_enabled: Option<bool> =
            sqlx::query_scalar("SELECT enabled FROM access_groups WHERE access_group_id = $1")
                .bind(access_group_id)
                .fetch_optional(&mut *tx)
                .await?;
        match group_enabled {
            None => return Err(StoreError::Conflict("access group not found")),
            Some(false) => return Err(StoreError::Conflict("access group is disabled")),
            Some(true) => {}
        }
        sqlx::query(
            "UPDATE subscriptions
             SET access_group_id = $2,
                 subscription_token = COALESCE(subscription_token, $3),
                 updated_at = $4
             WHERE id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .bind(access_group_id)
        .bind(token)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        sync_subscription_access_group_tx(&mut tx, subscription_id, access_group_id, now).await?;
        tx.commit().await?;
        self.subscription_access(subscription_id).await
    }

    /// Apply a provisioning preset to a subscription. A subscription may own
    /// only one Access Group; applying a template for a different group is a
    /// conflict. Repeating the same template stacks its default quota.
    pub async fn apply_provisioning_template(
        &self,
        subscription_id: u64,
        template_id: &str,
        token: &str,
        now: u64,
    ) -> Result<AppliedTemplate, StoreError> {
        let mut tx = self.pool.begin().await?;
        let template = sqlx::query(
            "SELECT pt.access_group_id, pt.quota_gb, pt.duration_h, pt.device_limit,
                    pt.burnable, pt.enabled, ag.enabled AS access_group_enabled
             FROM provisioning_templates pt
             JOIN access_groups ag ON ag.access_group_id = pt.access_group_id
             WHERE pt.template_id = $1",
        )
        .bind(template_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::Conflict("provisioning template not found"))?;
        let enabled: bool = template.try_get("enabled")?;
        if !enabled {
            return Err(StoreError::Conflict("provisioning template is disabled"));
        }
        let access_group_enabled: bool = template.try_get("access_group_enabled")?;
        if !access_group_enabled {
            return Err(StoreError::Conflict("access group is disabled"));
        }
        let access_group_id: String = template.try_get("access_group_id")?;
        let quota_gb = u64_from_i64(template.try_get("quota_gb")?)?;
        let duration_h = u16::try_from(template.try_get::<i32, _>("duration_h")?)
            .map_err(|_| StoreError::Corrupt("template duration out of range"))?;
        let device_limit = u8::try_from(template.try_get::<i32, _>("device_limit")?)
            .map_err(|_| StoreError::Corrupt("template device limit out of range"))?;
        let burnable: bool = template.try_get("burnable")?;

        let mut persisted = load_subscription_tx(&mut tx, subscription_id, true)
            .await?
            .ok_or(StoreError::UnknownSubscription(subscription_id))?;
        let existing_group: Option<String> =
            sqlx::query_scalar("SELECT access_group_id FROM subscriptions WHERE id = $1")
                .bind(id_i64(subscription_id)?)
                .fetch_one(&mut *tx)
                .await?;
        if let Some(existing) = existing_group
            && existing != access_group_id
        {
            return Err(StoreError::Conflict(
                "subscription already has a different access group",
            ));
        }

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
        .bind(token)
        .bind(now_i64(now)?)
        .fetch_one(&mut *tx)
        .await?;

        let quota_id = if quota_gb > 0 {
            let gb = u32::try_from(quota_gb)
                .map_err(|_| StoreError::Corrupt("template quota is too large"))?;
            let terms = crate::billing::Quota {
                gb,
                schedule: None,
                duration_h: if duration_h == 0 { 720 } else { duration_h },
                device_limit,
                priority: 0,
                burnable,
            };
            let effective = now.max(persisted.subscription.last_event_at());
            let quota_id = persisted.subscription.activate(terms, effective)?;
            persisted.control_version = persisted.control_version.saturating_add(1);
            persisted.next_event_at = next_event_at(&persisted.subscription)?;
            upsert_subscription(&mut tx, &persisted, now_i64(effective)?, true).await?;
            Some(quota_id)
        } else {
            None
        };

        sync_subscription_access_group_tx(&mut tx, subscription_id, &access_group_id, now).await?;
        let inbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT inbound_id FROM access_group_inbounds
             WHERE access_group_id = $1 ORDER BY inbound_id",
        )
        .bind(&access_group_id)
        .fetch_all(&mut *tx)
        .await?;
        let outbound_ids: Vec<String> = sqlx::query_scalar(
            "SELECT ago.outbound_id
             FROM access_group_outbounds ago
             JOIN outbounds o ON o.id = ago.outbound_id AND o.enabled
             WHERE ago.access_group_id = $1
             ORDER BY ago.outbound_id",
        )
        .bind(&access_group_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(AppliedTemplate {
            subscription_id,
            access_group_id,
            subscription_token,
            quota_id,
            control_version: persisted.control_version,
            inbound_ids,
            outbound_ids,
        })
    }

    /// Rotate the bearer token behind a subscription's public URL.
    pub async fn rotate_subscription_token(
        &self,
        subscription_id: u64,
        token: &str,
        now: u64,
    ) -> Result<Option<SubscriptionAccess>, StoreError> {
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE subscriptions
             SET subscription_token = $2, updated_at = $3
             WHERE id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .bind(token)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            tx.commit().await?;
            return Ok(None);
        }
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        Ok(Some(self.subscription_access(subscription_id).await?))
    }

    /// Resolve a complete public path token (including legacy `pkg/token`
    /// values) to its subscription id.
    pub async fn subscription_id_for_token(&self, token: &str) -> Result<Option<u64>, StoreError> {
        let id: Option<i64> =
            sqlx::query_scalar("SELECT id FROM subscriptions WHERE subscription_token = $1")
                .bind(token)
                .fetch_optional(&self.pool)
                .await?;
        id.map(u64_from_i64).transpose()
    }

    pub async fn set_subscription_route(
        &self,
        subscription_id: u64,
        inbound_id: Option<&str>,
        outbound_id: &str,
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO subscription_routes
                (subscription_id, inbound_id, outbound_id, updated_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (subscription_id, inbound_id) DO UPDATE SET
                outbound_id = EXCLUDED.outbound_id,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(id_i64(subscription_id)?)
        .bind(inbound_id.unwrap_or(""))
        .bind(outbound_id)
        .bind(now_i64(now)?)
        .execute(&mut *tx)
        .await?;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        self.subscription_access(subscription_id).await
    }

    /// Remove a route (default when `inbound_id` is `None`).
    pub async fn delete_subscription_route(
        &self,
        subscription_id: u64,
        inbound_id: Option<&str>,
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "DELETE FROM subscription_routes
             WHERE subscription_id = $1 AND inbound_id = $2",
        )
        .bind(id_i64(subscription_id)?)
        .bind(inbound_id.unwrap_or(""))
        .execute(&mut *tx)
        .await?;
        let _ = now;
        notify_subscription_nodes(&mut tx, subscription_id).await?;
        tx.commit().await?;
        self.subscription_access(subscription_id).await
    }

    pub async fn assigned_marks_for_node(
        &self,
        node_id: Id,
    ) -> Result<Vec<AssignedMark>, StoreError> {
        let rows = sqlx::query(
            "SELECT a.subscription_id, s.fwmark
             FROM assignments a JOIN subscriptions s ON s.id = a.subscription_id
             WHERE a.node_id = $1 ORDER BY a.subscription_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(AssignedMark {
                    subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
                    fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                })
            })
            .collect()
    }

    pub async fn routes_for_node(&self, node_id: Id) -> Result<Vec<NodeRoute>, StoreError> {
        let rows = sqlx::query(
            "SELECT a.subscription_id, r.fwmark, r.inbound_id, r.outbound_id, o.enabled
             FROM assignments a
             JOIN subscriptions s ON s.id = a.subscription_id
             JOIN subscription_routes r ON r.subscription_id = a.subscription_id
             JOIN outbounds o ON o.id = r.outbound_id
             WHERE a.node_id = $1
             ORDER BY a.subscription_id, r.inbound_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let inbound_id: String = row.try_get("inbound_id")?;
                Ok(NodeRoute {
                    subscription_id: u64_from_i64(row.try_get("subscription_id")?)?,
                    fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                    inbound_id: if inbound_id.is_empty() {
                        None
                    } else {
                        Some(inbound_id)
                    },
                    outbound_id: row.try_get("outbound_id")?,
                    outbound_enabled: row.try_get("enabled")?,
                })
            })
            .collect()
    }

    /// Inbound IDs each subscription may use according to its Access Group.
    ///
    /// Used when projecting node policy so stored credentials that the
    /// subscription's current Access Group does not grant never reach a node.
    pub async fn subscription_allowed_inbounds(
        &self,
    ) -> Result<BTreeMap<u64, BTreeSet<String>>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.id AS subscription_id, agi.inbound_id
             FROM subscriptions s
             JOIN access_groups ag
               ON ag.access_group_id = s.access_group_id AND ag.enabled
             JOIN access_group_inbounds agi
               ON agi.access_group_id = s.access_group_id
             ORDER BY s.id, agi.inbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut allowed: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
        for row in rows {
            let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
            let inbound_id: String = row.try_get("inbound_id")?;
            allowed
                .entry(subscription_id)
                .or_default()
                .insert(inbound_id);
        }
        Ok(allowed)
    }

    /// Outbound IDs each subscription may use according to its Access Group.
    ///
    /// Disabled outbounds are excluded here; node policy also checks the node's
    /// outbound set and enabled flag.
    pub async fn subscription_allowed_outbounds(
        &self,
    ) -> Result<BTreeMap<u64, BTreeSet<String>>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.id AS subscription_id, ago.outbound_id
             FROM subscriptions s
             JOIN access_groups ag
               ON ag.access_group_id = s.access_group_id AND ag.enabled
             JOIN access_group_outbounds ago
               ON ago.access_group_id = s.access_group_id
             JOIN outbounds o ON o.id = ago.outbound_id AND o.enabled
             ORDER BY s.id, ago.outbound_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut allowed: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
        for row in rows {
            let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
            let outbound_id: String = row.try_get("outbound_id")?;
            allowed
                .entry(subscription_id)
                .or_default()
                .insert(outbound_id);
        }
        Ok(allowed)
    }

    pub async fn subscription_access(
        &self,
        subscription_id: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        let row = sqlx::query(
            "SELECT s.fwmark, s.access_group_id, ag.name AS access_group_name,
                    ag.enabled AS access_group_enabled
             FROM subscriptions s
             LEFT JOIN access_groups ag ON ag.access_group_id = s.access_group_id
             WHERE s.id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::Conflict("subscription not found"))?;
        let fwmark = u64_from_i64(row.try_get("fwmark")?)?;
        let access_group_id: Option<String> = row.try_get("access_group_id")?;
        let access_group_name: Option<String> = row.try_get("access_group_name")?;
        let access_group_enabled: Option<bool> = row.try_get("access_group_enabled")?;
        let access_enabled = access_group_enabled.unwrap_or(false);
        let (inbound_ids, outbound_ids) = match (&access_group_id, access_enabled) {
            (Some(group_id), true) => (
                sqlx::query_scalar(
                    "SELECT inbound_id FROM access_group_inbounds
                     WHERE access_group_id = $1 ORDER BY inbound_id",
                )
                .bind(group_id)
                .fetch_all(&self.pool)
                .await?,
                sqlx::query_scalar(
                    "SELECT ago.outbound_id
                     FROM access_group_outbounds ago
                     JOIN outbounds o ON o.id = ago.outbound_id AND o.enabled
                     WHERE ago.access_group_id = $1
                     ORDER BY ago.outbound_id",
                )
                .bind(group_id)
                .fetch_all(&self.pool)
                .await?,
            ),
            _ => (Vec::new(), Vec::new()),
        };
        let route_rows = if access_group_id.is_some() && !access_enabled {
            Vec::new()
        } else {
            sqlx::query(
                "SELECT inbound_id, outbound_id, fwmark FROM subscription_routes
                 WHERE subscription_id = $1 ORDER BY inbound_id",
            )
            .bind(id_i64(subscription_id)?)
            .fetch_all(&self.pool)
            .await?
        };
        let routes = route_rows
            .iter()
            .map(|row| {
                let inbound_id: String = row.try_get("inbound_id")?;
                Ok(SubscriptionRoute {
                    inbound_id: if inbound_id.is_empty() {
                        None
                    } else {
                        Some(inbound_id)
                    },
                    outbound_id: row.try_get("outbound_id")?,
                    fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok(SubscriptionAccess {
            subscription_id,
            fwmark,
            access_group_id,
            access_group_name,
            inbound_ids,
            outbound_ids,
            routes,
        })
    }
}
