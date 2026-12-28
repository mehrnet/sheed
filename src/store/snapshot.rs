//! Consistent, read-only Postgres snapshots for multi-query request paths.

use super::*;

use sqlx::{PgPool, Postgres, Transaction};

/// A repeatable-read, read-only transaction reused for one request's reads.
///
/// The first query pins the MVCC snapshot, so every later method on this type
/// observes the same committed database revision even when admins update rows
/// concurrently.
pub struct ReadSnapshot<'a> {
    tx: Transaction<'a, Postgres>,
}

impl<'a> ReadSnapshot<'a> {
    pub(super) async fn new(pool: &'a PgPool) -> Result<Self, StoreError> {
        let tx = pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .await?;
        Ok(Self { tx })
    }

    /// Finish the read-only snapshot cleanly.
    pub async fn finish(self) -> Result<(), StoreError> {
        self.tx.commit().await?;
        Ok(())
    }

    pub async fn subscription_id_for_token(
        &mut self,
        token: &str,
    ) -> Result<Option<u64>, StoreError> {
        let id: Option<i64> =
            sqlx::query_scalar("SELECT id FROM subscriptions WHERE subscription_token = $1")
                .bind(token)
                .fetch_optional(&mut *self.tx)
                .await?;
        id.map(u64_from_i64).transpose()
    }

    pub async fn load_subscription(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        load_subscription_tx(&mut self.tx, subscription_id, false).await
    }

    pub async fn load_subscriptions(
        &mut self,
        subscription_ids: &[u64],
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        ledger::load_subscriptions_tx(&mut self.tx, subscription_ids).await
    }

    pub async fn subscription_billing_mode(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<BillingMode>, StoreError> {
        let row = sqlx::query("SELECT billing_mode FROM subscriptions WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&mut *self.tx)
            .await?;
        match row {
            Some(row) => {
                let value: String = row.try_get("billing_mode")?;
                Ok(Some(parse_billing_mode(&value)?))
            }
            None => Ok(None),
        }
    }

    pub async fn subscription_name(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT name FROM subscriptions WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&mut *self.tx)
            .await?;
        match row {
            Some(row) => Ok(row.try_get("name")?),
            None => Ok(None),
        }
    }

    pub async fn user_id_for_subscription(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<u64>, StoreError> {
        let row = sqlx::query("SELECT user_id FROM subscriptions WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&mut *self.tx)
            .await?;
        row.map(|row| {
            let user_id: i64 = row.try_get("user_id")?;
            u64_from_i64(user_id)
        })
        .transpose()
    }

    pub async fn subscription_entitlements(
        &mut self,
    ) -> Result<BTreeMap<u64, SubscriptionEntitlement>, StoreError> {
        access::subscription_entitlements_tx(&mut self.tx).await
    }

    pub async fn quota_overage(
        &mut self,
        subscription_id: u64,
    ) -> Result<BTreeMap<u64, u64>, StoreError> {
        overage::quota_overage_tx(&mut self.tx, subscription_id).await
    }

    pub async fn subscription_observations(
        &mut self,
        subscription_id: u64,
        since: u64,
        usage_limit: usize,
        ip_limit: usize,
    ) -> Result<ObservationSummary, StoreError> {
        observations::load_observation_summary_tx(
            &mut self.tx,
            subscription_id,
            since,
            usage_limit,
            ip_limit,
        )
        .await
    }

    pub async fn subscription_page_settings(
        &mut self,
    ) -> Result<SubscriptionPageSettings, StoreError> {
        subscription_pages::subscription_page_settings_tx(&mut self.tx).await
    }

    pub async fn subscription_user_page(
        &mut self,
        user_id: u64,
    ) -> Result<Option<SubscriptionUserPage>, StoreError> {
        subscription_pages::subscription_user_page_tx(&mut self.tx, user_id).await
    }

    pub async fn subscription_template(
        &mut self,
        template_id: &str,
    ) -> Result<Option<SubscriptionTemplateRecord>, StoreError> {
        subscription_pages::subscription_template_tx(&mut self.tx, template_id).await
    }

    pub async fn provisioning_template(
        &mut self,
        template_id: &str,
    ) -> Result<Option<ProvisioningTemplateRecord>, StoreError> {
        templates::provisioning_template_tx(&mut self.tx, template_id).await
    }

    pub async fn node_revoked(&mut self, node_id: Id) -> Result<Option<bool>, StoreError> {
        let row = sqlx::query("SELECT revoked FROM nodes WHERE id = $1")
            .bind(node_id.to_string())
            .fetch_optional(&mut *self.tx)
            .await?;
        row.map(|row| row.try_get::<bool, _>("revoked").map_err(StoreError::from))
            .transpose()
    }

    pub async fn nodes_for(&mut self, subscription_id: u64) -> Result<Vec<Id>, StoreError> {
        let rows = sqlx::query(
            "SELECT node_id FROM assignments WHERE subscription_id = $1 ORDER BY node_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&mut *self.tx)
        .await?;
        rows.iter()
            .map(|row| parse_id(row.try_get::<String, _>("node_id")?.as_str()))
            .collect()
    }

    pub async fn voucher_product(
        &mut self,
        provider_id: u16,
        product_id: u16,
    ) -> Result<Option<VoucherProductRecord>, StoreError> {
        voucher_products::voucher_product_tx(&mut self.tx, provider_id, product_id).await
    }

    pub async fn access_group_enabled(
        &mut self,
        access_group_id: &str,
    ) -> Result<Option<bool>, StoreError> {
        access_groups::access_group_enabled_tx(&mut self.tx, access_group_id).await
    }

    pub async fn list_access_groups(&mut self) -> Result<Vec<AccessGroupRecord>, StoreError> {
        access_groups::list_access_groups_tx(&mut self.tx).await
    }

    pub async fn subscription_access_group(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT access_group_id FROM subscriptions WHERE id = $1")
            .bind(id_i64(subscription_id)?)
            .fetch_optional(&mut *self.tx)
            .await?;
        match row {
            Some(row) => row.try_get("access_group_id").map_err(Into::into),
            None => Ok(None),
        }
    }

    pub async fn redemption(
        &mut self,
        provider_id: u16,
        order_id: u32,
    ) -> Result<Option<RedemptionRecord>, StoreError> {
        get_redemption_tx(
            &mut self.tx,
            ProviderOrder {
                provider_id,
                order_id,
            },
        )
        .await
    }

    pub async fn subscription_token(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<String>, StoreError> {
        subscriptions::subscription_token_tx(&mut self.tx, subscription_id).await
    }

    pub async fn subscription_manager(
        &mut self,
        subscription_id: u64,
    ) -> Result<Option<Option<u64>>, StoreError> {
        subscriptions::subscription_manager_tx(&mut self.tx, subscription_id).await
    }

    pub async fn list_subscription_summaries(
        &mut self,
        limit: usize,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        subscriptions::list_subscription_summaries_tx(&mut self.tx, limit).await
    }

    pub async fn list_subscriptions_page_scoped(
        &mut self,
        query: Option<&str>,
        after: Option<u64>,
        limit: usize,
        managed_by: Option<u64>,
    ) -> Result<SubscriptionPage, StoreError> {
        subscriptions::list_subscriptions_page_scoped_tx(
            &mut self.tx,
            query,
            after,
            limit,
            managed_by,
        )
        .await
    }

    pub async fn channel_summaries_for_user(
        &mut self,
        user_id: u64,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        subscriptions::channel_summaries_for_user_tx(&mut self.tx, user_id).await
    }

    pub async fn inbound_route_outbounds(
        &mut self,
    ) -> Result<Vec<(String, String, bool)>, StoreError> {
        inbounds::inbound_route_outbounds_tx(&mut self.tx).await
    }

    /// Assignment target nodes for each subscription at this snapshot revision.
    /// Durable assignment ids and subscription control versions for one node
    /// at this snapshot revision, used for missed-notification recovery.
    pub async fn node_reconcile_state(
        &mut self,
        node_id: Id,
    ) -> Result<(BTreeSet<u64>, BTreeMap<u64, i64>), StoreError> {
        let rows = sqlx::query(
            "SELECT a.subscription_id, s.control_version
             FROM assignments a
             JOIN subscriptions s ON s.id = a.subscription_id
             WHERE a.node_id = $1
             ORDER BY a.subscription_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&mut *self.tx)
        .await?;
        let mut assigned = BTreeSet::new();
        let mut versions = BTreeMap::new();
        for row in rows {
            let id = u64_from_i64(row.try_get("subscription_id")?)?;
            let version: i64 = row.try_get("control_version")?;
            assigned.insert(id);
            versions.insert(id, version);
        }
        Ok((assigned, versions))
    }

    pub async fn assignment_targets(
        &mut self,
        subscription_ids: &[u64],
    ) -> Result<BTreeMap<u64, Vec<Id>>, StoreError> {
        let mut out = BTreeMap::new();
        for subscription_id in subscription_ids {
            let nodes = self.nodes_for(*subscription_id).await?;
            if !nodes.is_empty() {
                out.insert(*subscription_id, nodes);
            }
        }
        Ok(out)
    }

    pub async fn list_inbounds(&mut self) -> Result<Vec<InboundRecord>, StoreError> {
        inbounds::list_inbounds_tx(&mut self.tx).await
    }

    pub async fn inbounds_for_node(
        &mut self,
        node_id: Id,
    ) -> Result<Vec<InboundRecord>, StoreError> {
        let target = node_id.to_string();
        Ok(self
            .list_inbounds()
            .await?
            .into_iter()
            .filter(|inbound| inbound.nodes.iter().any(|node| node == &target))
            .collect())
    }

    pub async fn list_outbounds(&mut self) -> Result<Vec<OutboundRecord>, StoreError> {
        outbounds::list_outbounds_tx(&mut self.tx).await
    }

    pub async fn outbounds_for_node(
        &mut self,
        node_id: Id,
    ) -> Result<Vec<OutboundRecord>, StoreError> {
        let target = node_id.to_string();
        Ok(self
            .list_outbounds()
            .await?
            .into_iter()
            .filter(|outbound| outbound.nodes.iter().any(|node| node == &target))
            .collect())
    }

    pub async fn list_nodes(&mut self) -> Result<Vec<NodeSummary>, StoreError> {
        nodes::list_nodes_tx(&mut self.tx).await
    }

    pub async fn list_listener_groups(&mut self) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        inbounds::list_listener_groups_tx(&mut self.tx).await
    }

    pub async fn assigned_marks_for_node(
        &mut self,
        node_id: Id,
    ) -> Result<Vec<AssignedMark>, StoreError> {
        access::assigned_marks_for_node_tx(&mut self.tx, node_id).await
    }

    pub async fn replica_generation(&mut self) -> Result<u64, StoreError> {
        replica::replica_generation_tx(&mut self.tx).await
    }

    pub async fn replica_projection(
        &mut self,
    ) -> Result<crate::replica::ReplicaProjection, StoreError> {
        replica::replica_projection_tx(&mut self.tx).await
    }

    pub async fn replica_update(&mut self, after: u64) -> Result<ReplicaUpdate, StoreError> {
        replica::replica_update_tx(&mut self.tx, after).await
    }

    pub async fn replica_refresh(&mut self, after: u64) -> Result<ReplicaRefresh, StoreError> {
        replica::replica_refresh_tx(&mut self.tx, after).await
    }
}

/// Policy source data loaded inside the node-locked policy transaction.
pub struct NodePolicyData {
    pub inbound_records: Vec<InboundRecord>,
    pub outbound_records: Vec<OutboundRecord>,
    pub entitlements: BTreeMap<u64, SubscriptionEntitlement>,
    pub assigned_marks: Vec<AssignedMark>,
    pub persisted: Vec<PersistedSubscription>,
    /// Last reported node capabilities, read in the same node-locked
    /// repeatable-read transaction as the policy source rows.
    pub node_capabilities: Option<serde_json::Value>,
}

/// Repeatable-read, node-locked transaction for policy generation and
/// listener-group reconciliation.
pub struct NodePolicyTransaction<'a> {
    tx: Transaction<'a, Postgres>,
    node_id: Id,
}

pub(super) async fn try_lock_node_policy_tx(
    tx: &mut Transaction<'_, Postgres>,
    node_id: Id,
) -> Result<bool, StoreError> {
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("sheed_node_policy:{node_id}"))
            .fetch_one(&mut **tx)
            .await?;
    Ok(locked)
}

impl PgStore {
    /// Start a repeatable-read transaction serialized on one node's policy and
    /// listener groups. Contended attempts are restarted so the snapshot is
    /// fresh once the lock is acquired.
    pub async fn node_policy_transaction(
        &self,
        node_id: Id,
    ) -> Result<NodePolicyTransaction<'_>, StoreError> {
        loop {
            let mut tx = self
                .pool
                .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
                .await?;
            if !try_lock_node_policy_tx(&mut tx, node_id).await? {
                tx.rollback().await?;
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                continue;
            }
            return Ok(NodePolicyTransaction { tx, node_id });
        }
    }
}

impl NodePolicyTransaction<'_> {
    pub async fn load_data(&mut self) -> Result<NodePolicyData, StoreError> {
        let node_id = self.node_id;
        let target = node_id.to_string();
        let inbound_records = inbounds::list_inbounds_tx(&mut self.tx)
            .await?
            .into_iter()
            .filter(|inbound| inbound.nodes.iter().any(|node| node == &target))
            .collect();
        let outbound_records = outbounds::list_outbounds_tx(&mut self.tx)
            .await?
            .into_iter()
            .filter(|outbound| outbound.nodes.iter().any(|node| node == &target))
            .collect();
        let entitlements = access::subscription_entitlements_tx(&mut self.tx).await?;
        let assigned_marks = access::assigned_marks_for_node_tx(&mut self.tx, node_id).await?;
        let ids: Vec<u64> = assigned_marks
            .iter()
            .map(|assigned| assigned.subscription_id)
            .collect();
        let persisted = ledger::load_subscriptions_tx(&mut self.tx, &ids).await?;
        let node_capabilities: Option<serde_json::Value> =
            sqlx::query_scalar("SELECT capabilities FROM nodes WHERE id = $1")
                .bind(&target)
                .fetch_optional(&mut *self.tx)
                .await?
                .flatten();
        Ok(NodePolicyData {
            inbound_records,
            outbound_records,
            entitlements,
            assigned_marks,
            persisted,
            node_capabilities,
        })
    }

    pub async fn reconcile_listener_groups(
        &mut self,
        groups: &[ListenerGroupInput],
        now: u64,
    ) -> Result<Vec<ListenerGroupRecord>, StoreError> {
        inbounds::reconcile_listener_groups_tx(&mut self.tx, &self.node_id.to_string(), groups, now)
            .await
    }

    /// Return the node's stable policy generation for this content hash.
    ///
    /// Content changes increment the durable generation; identical content
    /// reuses it. The node-locked transaction serializes concurrent panels.
    pub async fn assign_policy_generation(&mut self, content_hash: u64) -> Result<u64, StoreError> {
        let node_id = self.node_id.to_string();
        let hash = content_hash.to_be_bytes().to_vec();
        let row = sqlx::query(
            "SELECT generation, content_hash
             FROM node_policy_versions
             WHERE node_id = $1
             FOR UPDATE",
        )
        .bind(&node_id)
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            sqlx::query(
                "INSERT INTO node_policy_versions (node_id, generation, content_hash)
                 VALUES ($1, 1, $2)",
            )
            .bind(&node_id)
            .bind(&hash)
            .execute(&mut *self.tx)
            .await?;
            return Ok(1);
        };
        let generation: i64 = row.try_get("generation")?;
        let existing: Vec<u8> = row.try_get("content_hash")?;
        if existing.as_slice() == hash.as_slice() {
            return u64_from_i64(generation);
        }
        let next = generation
            .checked_add(1)
            .ok_or(StoreError::Corrupt("policy generation overflow"))?;
        sqlx::query(
            "UPDATE node_policy_versions
             SET generation = $2, content_hash = $3
             WHERE node_id = $1",
        )
        .bind(&node_id)
        .bind(next)
        .bind(&hash)
        .execute(&mut *self.tx)
        .await?;
        u64_from_i64(next)
    }

    pub async fn finish(self) -> Result<(), StoreError> {
        self.tx.commit().await?;
        Ok(())
    }
}
