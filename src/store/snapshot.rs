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
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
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
