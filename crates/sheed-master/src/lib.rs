//! Durable master service.
//!
//! [`MasterService`] combines the pure [`MasterHub`] control brain with the
//! SQLite [`Store`]. Every ledger mutation is written through before the
//! service acknowledges it; startup reconstructs the exact hub state from the
//! persisted subscription snapshots, control versions, and assignments.
//!
//! Voucher redemption is delegated to the store's single transaction and then
//! applied to the in-memory hub. A crash cannot burn a voucher without also
//! persisting the granted package.

pub mod server;

use sheed_billing::Subscription;
use sheed_control::{
    ConnectionId, MasterConfig, MasterError, MasterHub, Message, NodeId, SubscriptionId,
    UnassignReason,
};
use sheed_store::{RedeemResult, RedeemTarget, Store, StoreError};

pub use sheed_store::{RedeemOutcome, RedeemTarget as Target};

/// Parameters for opening a durable master.
pub struct MasterService {
    hub: MasterHub,
    store: Store,
    key: muv::MasterKey,
}

impl MasterService {
    /// Open a store path and reconstruct the hub.
    pub fn open(
        store: Store,
        key: muv::MasterKey,
        config: MasterConfig,
    ) -> Result<Self, ServiceError> {
        let mut hub = MasterHub::new(config)?;
        let persisted = store.load()?;

        let mut known = std::collections::BTreeSet::new();
        let mut newest_event = 0;
        for subscription in persisted.subscriptions {
            known.insert(subscription.id);
            newest_event = newest_event.max(subscription.subscription.last_event_at());
            hub.load_subscription(
                subscription.id,
                subscription.subscription,
                subscription.control_version,
            )?;
        }
        // Seed the monotonic clock from durable state so the first incoming
        // message cannot look like a time reversal.
        hub.observe_time(newest_event);
        for (node_id, subscription_id) in persisted.assignments {
            if !known.contains(&subscription_id) {
                return Err(ServiceError::Corrupt(
                    "assignment references a missing subscription",
                ));
            }
            hub.load_assignment(node_id, subscription_id);
        }

        Ok(Self { hub, store, key })
    }

    pub fn open_path(
        path: impl AsRef<std::path::Path>,
        key: muv::MasterKey,
        config: MasterConfig,
    ) -> Result<Self, ServiceError> {
        Self::open(Store::open(path)?, key, config)
    }

    pub fn open_in_memory(key: muv::MasterKey, config: MasterConfig) -> Result<Self, ServiceError> {
        Self::open(Store::open_in_memory()?, key, config)
    }

    pub fn hub(&self) -> &MasterHub {
        &self.hub
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        self.hub.next_deadline(now)
    }

    pub fn connect(&mut self) -> ConnectionId {
        self.hub.connect()
    }

    pub fn disconnect(&mut self, connection_id: ConnectionId) {
        self.hub.disconnect(connection_id);
    }

    /// Handle one control message and persist every ledger change it caused.
    pub fn handle(
        &mut self,
        connection_id: ConnectionId,
        message: Message,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.handle(connection_id, message, now);
        self.persist_dirty(self.hub.now())?;
        Ok(out)
    }

    /// Process time transitions and persist any resulting state changes.
    pub fn tick(&mut self, now: u64) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.tick(now);
        self.persist_dirty(self.hub.now())?;
        Ok(out)
    }

    pub fn insert_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        subscription: Subscription,
        now: u64,
    ) -> Result<(), ServiceError> {
        self.hub
            .insert_subscription(subscription_id, subscription)?;
        self.persist_dirty(now)
    }

    pub fn insert_empty_subscription(
        &mut self,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Result<(), ServiceError> {
        self.hub.insert_empty_subscription(subscription_id)?;
        self.persist_dirty(now)
    }

    pub fn assign(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.assign(node_id, subscription_id, now)?;
        self.store.save_assignment(node_id, subscription_id)?;
        self.persist_dirty(self.hub.now())?;
        Ok(out)
    }

    pub fn unassign(
        &mut self,
        node_id: NodeId,
        subscription_id: SubscriptionId,
        reason: UnassignReason,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.unassign(node_id, subscription_id, reason);
        self.store.remove_assignment(node_id, subscription_id)?;
        Ok(out)
    }

    pub fn activate(
        &mut self,
        subscription_id: SubscriptionId,
        package: sheed_billing::Package,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.activate(subscription_id, package, now)?;
        self.persist_dirty(self.hub.now())?;
        Ok(out)
    }

    pub fn credit(
        &mut self,
        subscription_id: SubscriptionId,
        centi: u64,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.credit(subscription_id, centi, now)?;
        self.persist_dirty(self.hub.now())?;
        Ok(out)
    }

    pub fn burn(
        &mut self,
        subscription_id: SubscriptionId,
        package_id: u64,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.burn(subscription_id, package_id, now)?;
        self.persist_dirty(self.hub.now())?;
        Ok(out)
    }

    pub fn set_active_devices(
        &mut self,
        subscription_id: SubscriptionId,
        devices: u32,
        now: u64,
    ) -> Result<Vec<(ConnectionId, Message)>, ServiceError> {
        let out = self.hub.set_active_devices(subscription_id, devices, now)?;
        self.persist_dirty(now)?;
        Ok(out)
    }

    /// Atomically redeem a voucher, then mirror the granted subscription into
    /// the hub.
    pub fn redeem(
        &mut self,
        token: &str,
        target: RedeemTarget,
        now: u64,
    ) -> Result<(RedeemResult, Vec<(ConnectionId, Message)>), ServiceError> {
        let result = self.store.redeem(&self.key, token, target, now)?;
        // The store may have applied the change at a later timestamp than the
        // caller's clock (it clamps to the persisted last event).
        let effective = self
            .hub
            .observe_time(now.max(result.subscription.last_event_at()));
        self.hub.load_subscription(
            result.subscription_id,
            result.subscription.clone(),
            result.control_version,
        )?;
        // A top-up changes the active package/remaining bytes; connected nodes
        // need the new snapshot immediately.
        let messages = self.hub.broadcast(result.subscription_id, effective);
        self.persist_dirty(self.hub.now())?;
        Ok((result, messages))
    }

    fn persist_dirty(&mut self, now: u64) -> Result<(), ServiceError> {
        let dirty = self.hub.take_dirty();
        if dirty.is_empty() {
            return Ok(());
        }

        // Clone the state so a failed save can restore the dirty markers
        // without holding a borrow on the hub.
        let mut owned = Vec::with_capacity(dirty.len());
        for subscription_id in &dirty {
            let subscription = self
                .hub
                .registry()
                .subscription(*subscription_id)
                .ok_or(ServiceError::Corrupt(
                    "dirty subscription is missing from the registry",
                ))?
                .clone();
            let version =
                self.hub
                    .registry()
                    .version(*subscription_id)
                    .ok_or(ServiceError::Corrupt(
                        "dirty subscription has no control version",
                    ))?;
            owned.push((*subscription_id, subscription, version));
        }

        let refs: Vec<(u64, &Subscription, u64)> = owned
            .iter()
            .map(|(id, subscription, version)| (*id, subscription, *version))
            .collect();
        if let Err(error) = self.store.save_subscriptions(&refs, now) {
            self.hub.restore_dirty(dirty);
            return Err(error.into());
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("master error: {0}")]
    Master(#[from] MasterError),
    #[error("corrupt master state: {0}")]
    Corrupt(&'static str),
}

pub use server::{ServerError, ServerHandle, serve_connection, serve_tcp_insecure};
