//! Subscription access and route store methods.

use super::templates::load_template_for_apply_tx;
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
        self.set_subscription_access_group_with_generator(
            subscription_id,
            access_group_id,
            token,
            now,
            None,
        )
        .await
    }

    /// Replace the subscription's Access Group and, when a generator is
    /// supplied, provision credentials and the default route in the same
    /// transaction. Without a generator this preserves admin-managed
    /// credential/route semantics for direct store callers.
    pub async fn set_subscription_access_group_with_generator(
        &self,
        subscription_id: u64,
        access_group_id: &str,
        token: Option<&str>,
        now: u64,
        generator: Option<&redemption::CredentialGenerator<'_>>,
    ) -> Result<SubscriptionAccess, StoreError> {
        loop {
            let mut tx = self.pool.begin().await?;
            match access_groups::lock_access_group_tx(&mut tx, access_group_id).await? {
                None => return Err(StoreError::Conflict("access group not found")),
                Some(false) => return Err(StoreError::Conflict("access group is disabled")),
                Some(true) => {}
            }
            let old_group: Option<String> =
                sqlx::query_scalar("SELECT access_group_id FROM subscriptions WHERE id = $1")
                    .bind(id_i64(subscription_id)?)
                    .fetch_optional(&mut *tx)
                    .await?
                    .flatten();
            let mut extra_inbounds = Vec::new();
            if let Some(old_group) = old_group.as_deref()
                && old_group != access_group_id
            {
                extra_inbounds =
                    access_groups::access_group_inbound_ids_tx(&mut tx, old_group).await?;
            }
            access_groups::lock_access_group_scope_tx(
                &mut tx,
                access_group_id,
                &extra_inbounds,
                &[subscription_id],
            )
            .await?;
            // The initial old-group read happened before the subscription
            // row lock. Re-read it now that the subscription is locked; a
            // concurrent group change means the old group's inbounds/nodes
            // were not included in the lock scope, so retry with fresh state.
            let locked_group: Option<String> = sqlx::query_scalar(
                "SELECT access_group_id FROM subscriptions WHERE id = $1 FOR UPDATE",
            )
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
            if locked_group != old_group {
                tx.rollback().await?;
                continue;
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
            sync_subscription_access_group_tx(&mut tx, subscription_id, access_group_id, now)
                .await?;
            if let Some(generator) = generator {
                redemption::provision_access_group_tx(
                    &mut tx,
                    subscription_id,
                    access_group_id,
                    now,
                    Some(generator),
                )
                .await?;
            }
            let mut entitlements = subscription_entitlements_tx(&mut tx).await?;
            let access = entitlements
                .remove(&subscription_id)
                .ok_or(StoreError::UnknownSubscription(subscription_id))?;
            tx.commit().await?;
            return Ok(access);
        }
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
        self.apply_provisioning_template_with_generator(
            subscription_id,
            template_id,
            token,
            now,
            None,
        )
        .await
    }

    /// Apply a provisioning template and, when a generator is supplied,
    /// provision its Access Group credentials and default route in the same
    /// transaction. Without a generator this preserves admin-managed
    /// credential/route semantics for direct store callers.
    pub async fn apply_provisioning_template_with_generator(
        &self,
        subscription_id: u64,
        template_id: &str,
        token: &str,
        now: u64,
        generator: Option<&redemption::CredentialGenerator<'_>>,
    ) -> Result<AppliedTemplate, StoreError> {
        let mut tx = self.pool.begin().await?;
        let template = load_template_for_apply_tx(&mut tx, template_id, now).await?;
        let access_group_id = template.access_group_id;
        let quota_terms = template.quota_terms;
        match access_groups::lock_access_group_tx(&mut tx, &access_group_id).await? {
            Some(true) => {}
            _ => return Err(StoreError::Conflict("access group is disabled")),
        }
        access_groups::lock_access_group_scope_tx(
            &mut tx,
            &access_group_id,
            &[],
            &[subscription_id],
        )
        .await?;
        let applied = apply_template_body_tx(
            &mut tx,
            subscription_id,
            &access_group_id,
            quota_terms,
            token,
            now,
            generator,
        )
        .await?;
        tx.commit().await?;
        Ok(applied)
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
        crate::id::validate_storage_ident(outbound_id)
            .map_err(|_| StoreError::Conflict("invalid outbound id"))?;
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

    /// Validate and replace one subscription route inside one transaction.
    pub async fn set_subscription_route_checked(
        &self,
        subscription_id: u64,
        inbound_id: Option<&str>,
        outbound_id: &str,
        now: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        crate::id::validate_storage_ident(outbound_id)
            .map_err(|_| StoreError::Conflict("invalid outbound id"))?;
        let mut tx = self.pool.begin().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                .bind(id_i64(subscription_id)?)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::UnknownSubscription(subscription_id));
        }
        let mut entitlements = subscription_entitlements_tx(&mut tx).await?;
        let access = entitlements
            .remove(&subscription_id)
            .ok_or(StoreError::UnknownSubscription(subscription_id))?;
        if !access.outbound_ids.iter().any(|id| id == outbound_id) {
            return Err(StoreError::Conflict(
                "outbound is not allowed for this subscription",
            ));
        }
        if let Some(inbound_id) = inbound_id
            && !access.inbound_ids.iter().any(|id| id == inbound_id)
        {
            return Err(StoreError::Conflict(
                "inbound is not allowed for this subscription",
            ));
        }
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
        let mut entitlements = subscription_entitlements_tx(&mut tx).await?;
        let access = entitlements
            .remove(&subscription_id)
            .ok_or(StoreError::UnknownSubscription(subscription_id))?;
        tx.commit().await?;
        Ok(access)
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
    /// Kept for compatibility; derived from the authoritative entitlement
    /// projection.
    pub async fn subscription_allowed_inbounds(
        &self,
    ) -> Result<BTreeMap<u64, BTreeSet<String>>, StoreError> {
        Ok(self
            .subscription_entitlements()
            .await?
            .into_iter()
            .map(|(id, entitlement)| (id, entitlement.inbound_ids.into_iter().collect()))
            .collect())
    }

    /// Outbound IDs each subscription may use according to its Access Group.
    ///
    /// Disabled outbounds are excluded here; derived from the authoritative
    /// entitlement projection.
    pub async fn subscription_allowed_outbounds(
        &self,
    ) -> Result<BTreeMap<u64, BTreeSet<String>>, StoreError> {
        Ok(self
            .subscription_entitlements()
            .await?
            .into_iter()
            .map(|(id, entitlement)| (id, entitlement.outbound_ids.into_iter().collect()))
            .collect())
    }

    /// Build the authoritative eligibility projection for every subscription.
    ///
    /// Public subscription output, node policy, and protocol rendering consume
    /// this projection instead of re-deriving group, inbound, outbound, route,
    /// user, or assignment eligibility independently.
    pub async fn subscription_entitlements(
        &self,
    ) -> Result<BTreeMap<u64, SubscriptionEntitlement>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let entitlements = snapshot.subscription_entitlements().await?;
        snapshot.finish().await?;
        Ok(entitlements)
    }

    pub async fn subscription_entitlement(
        &self,
        subscription_id: u64,
    ) -> Result<SubscriptionEntitlement, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let mut entitlements = snapshot.subscription_entitlements().await?;
        let entitlement = entitlements
            .remove(&subscription_id)
            .ok_or(StoreError::Conflict("subscription not found"));
        snapshot.finish().await?;
        entitlement
    }

    pub async fn assigned_marks_for_node(
        &self,
        node_id: Id,
    ) -> Result<Vec<AssignedMark>, StoreError> {
        let mut snapshot = self.read_snapshot().await?;
        let marks = snapshot.assigned_marks_for_node(node_id).await?;
        snapshot.finish().await?;
        Ok(marks)
    }

    pub async fn subscription_access(
        &self,
        subscription_id: u64,
    ) -> Result<SubscriptionAccess, StoreError> {
        self.subscription_entitlement(subscription_id).await
    }
}

/// Apply a validated template/quota inside an existing transaction whose
/// Access Group resources and subscription row are already locked.
pub(super) async fn apply_template_body_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    access_group_id: &str,
    quota_terms: Option<crate::billing::Quota>,
    token: &str,
    now: u64,
    generator: Option<&redemption::CredentialGenerator<'_>>,
) -> Result<AppliedTemplate, StoreError> {
    let mut persisted = load_subscription_tx(tx, subscription_id, true)
        .await?
        .ok_or(StoreError::UnknownSubscription(subscription_id))?;
    let mode_row =
        sqlx::query("SELECT access_group_id, billing_mode FROM subscriptions WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_one(&mut **tx)
            .await?;
    let existing_group: Option<String> = mode_row.try_get("access_group_id")?;
    let mode_value: String = mode_row.try_get("billing_mode")?;
    let billing_mode = parse_billing_mode(&mode_value)?;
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
    .bind(access_group_id)
    .bind(token)
    .bind(now_i64(now)?)
    .fetch_one(&mut **tx)
    .await?;

    let quota_id = if let Some(terms) = quota_terms {
        if billing_mode == crate::billing::BillingMode::Fixed
            && !persisted.subscription.quotas().is_empty()
        {
            return Err(crate::billing::BillingError::FixedBillingNoStacking.into());
        }
        let effective = now.max(persisted.subscription.last_event_at());
        let quota_id = persisted.subscription.activate(terms, effective)?;
        persisted.control_version = persisted.control_version.saturating_add(1);
        persisted.next_event_at = next_event_at(&persisted.subscription)?;
        upsert_subscription(tx, &persisted, now_i64(effective)?, true).await?;
        Some(quota_id)
    } else {
        None
    };

    sync_subscription_access_group_tx(tx, subscription_id, access_group_id, now).await?;
    if let Some(generator) = generator {
        redemption::provision_access_group_tx(
            tx,
            subscription_id,
            access_group_id,
            now,
            Some(generator),
        )
        .await?;
    }
    let (inbound_ids, outbound_ids) =
        super::templates::template_access_lists_tx(tx, access_group_id).await?;
    Ok(AppliedTemplate {
        subscription_id,
        access_group_id: access_group_id.to_owned(),
        subscription_token,
        quota_id,
        control_version: persisted.control_version,
        inbound_ids,
        outbound_ids,
    })
}

pub(super) async fn subscription_entitlements_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<BTreeMap<u64, SubscriptionEntitlement>, StoreError> {
    let subscription_rows = sqlx::query(
        "SELECT s.id AS subscription_id, s.fwmark, s.access_group_id,
                ag.name AS access_group_name,
                COALESCE(ag.description, '') AS access_group_description,
                COALESCE(ag.enabled, FALSE) AS access_enabled
         FROM subscriptions s
         LEFT JOIN access_groups ag ON ag.access_group_id = s.access_group_id
         ORDER BY s.id",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut entitlements: BTreeMap<u64, SubscriptionEntitlement> = BTreeMap::new();
    for row in subscription_rows {
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        entitlements.insert(
            subscription_id,
            SubscriptionEntitlement {
                subscription_id,
                fwmark: u64_from_i64(row.try_get("fwmark")?)?,
                access_group_id: row.try_get("access_group_id")?,
                access_group_name: row.try_get("access_group_name")?,
                access_group_description: row.try_get("access_group_description")?,
                access_enabled: row.try_get("access_enabled")?,
                inbound_ids: Vec::new(),
                outbound_ids: Vec::new(),
                routes: Vec::new(),
                enabled_inbound_ids: Vec::new(),
                users_by_inbound: BTreeMap::new(),
                open_routes: BTreeMap::new(),
                assigned_node_ids: BTreeSet::new(),
            },
        );
    }

    let inbound_rows = sqlx::query(
        "SELECT s.id AS subscription_id, agi.inbound_id,
                COALESCE(i.enabled, FALSE) AS inbound_enabled
         FROM subscriptions s
         JOIN access_groups ag
           ON ag.access_group_id = s.access_group_id AND ag.enabled
         JOIN access_group_inbounds agi
           ON agi.access_group_id = s.access_group_id
         LEFT JOIN inbounds i ON i.id = agi.inbound_id
         ORDER BY s.id, agi.inbound_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in inbound_rows {
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        let inbound_id: String = row.try_get("inbound_id")?;
        let inbound_enabled: bool = row.try_get("inbound_enabled")?;
        if let Some(entitlement) = entitlements.get_mut(&subscription_id) {
            entitlement.inbound_ids.push(inbound_id.clone());
            if inbound_enabled {
                entitlement.enabled_inbound_ids.push(inbound_id);
            }
        }
    }

    let outbound_rows = sqlx::query(
        "SELECT s.id AS subscription_id, ago.outbound_id
         FROM subscriptions s
         JOIN access_groups ag
           ON ag.access_group_id = s.access_group_id AND ag.enabled
         JOIN access_group_outbounds ago
           ON ago.access_group_id = s.access_group_id
         JOIN outbounds o ON o.id = ago.outbound_id AND o.enabled
         ORDER BY s.id, ago.outbound_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in outbound_rows {
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        let outbound_id: String = row.try_get("outbound_id")?;
        if let Some(entitlement) = entitlements.get_mut(&subscription_id) {
            entitlement.outbound_ids.push(outbound_id);
        }
    }

    let route_rows = sqlx::query(
        "SELECT r.subscription_id, r.inbound_id, r.outbound_id, r.fwmark
         FROM subscription_routes r
         JOIN subscriptions s ON s.id = r.subscription_id
         LEFT JOIN access_groups ag ON ag.access_group_id = s.access_group_id
         WHERE s.access_group_id IS NULL OR COALESCE(ag.enabled, FALSE)
         ORDER BY r.subscription_id, r.inbound_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in route_rows {
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        let inbound_id: String = row.try_get("inbound_id")?;
        let Some(entitlement) = entitlements.get_mut(&subscription_id) else {
            continue;
        };
        entitlement.routes.push(SubscriptionRoute {
            inbound_id: if inbound_id.is_empty() {
                None
            } else {
                Some(inbound_id)
            },
            outbound_id: row.try_get("outbound_id")?,
            fwmark: u64_from_i64(row.try_get("fwmark")?)?,
        });
    }

    let user_rows = sqlx::query(
        "SELECT s.id AS subscription_id, iu.inbound_id,
                iu.subscription_id AS user_subscription_id,
                iu.enabled AS user_enabled,
                COALESCE(i.enabled, FALSE) AS inbound_enabled
         FROM subscriptions s
         JOIN access_groups ag
           ON ag.access_group_id = s.access_group_id AND ag.enabled
         JOIN access_group_inbounds agi
           ON agi.access_group_id = s.access_group_id
         JOIN inbound_users iu
           ON iu.inbound_id = agi.inbound_id
          AND iu.subscription_id = s.id
         LEFT JOIN inbounds i ON i.id = iu.inbound_id
         ORDER BY s.id, iu.inbound_id, iu.subscription_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in user_rows {
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        let Some(entitlement) = entitlements.get_mut(&subscription_id) else {
            continue;
        };
        entitlement
            .users_by_inbound
            .entry(row.try_get("inbound_id")?)
            .or_default()
            .push(EntitlementUser {
                subscription_id: u64_from_i64(row.try_get("user_subscription_id")?)?,
                enabled: row.try_get("user_enabled")?,
                inbound_enabled: row.try_get("inbound_enabled")?,
            });
    }

    let assignment_rows = sqlx::query(
        "SELECT a.subscription_id, a.node_id
         FROM assignments a
         JOIN subscriptions s ON s.id = a.subscription_id
         ORDER BY a.subscription_id, a.node_id",
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in assignment_rows {
        let subscription_id = u64_from_i64(row.try_get("subscription_id")?)?;
        if let Some(entitlement) = entitlements.get_mut(&subscription_id) {
            entitlement
                .assigned_node_ids
                .insert(row.try_get("node_id")?);
        }
    }

    for entitlement in entitlements.values_mut() {
        let mut open_routes = BTreeMap::new();
        for inbound_id in &entitlement.enabled_inbound_ids {
            let Some(outbound_id) = entitlement.route_outbound(inbound_id) else {
                continue;
            };
            if entitlement.allows_outbound(outbound_id) {
                open_routes.insert(inbound_id.clone(), outbound_id.to_owned());
            }
        }
        entitlement.open_routes = open_routes;
    }
    Ok(entitlements)
}

pub(super) async fn assigned_marks_for_node_tx(
    tx: &mut Transaction<'_, Postgres>,
    node_id: Id,
) -> Result<Vec<AssignedMark>, StoreError> {
    let rows = sqlx::query(
        "SELECT a.subscription_id, s.fwmark
         FROM assignments a JOIN subscriptions s ON s.id = a.subscription_id
         WHERE a.node_id = $1 ORDER BY a.subscription_id",
    )
    .bind(node_id.to_string())
    .fetch_all(&mut **tx)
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
