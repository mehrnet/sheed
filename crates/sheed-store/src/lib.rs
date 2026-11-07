//! Postgres-authoritative master state.
//!
//! The ledger is not cached as the source of truth. Reports, time ticks, and
//! redemptions each run in a Postgres transaction with row locks, so two
//! master processes can overlap during a blue/green deployment without
//! diverging.
//!
//! `pg_notify` is emitted in the same transaction for:
//!
//! * `sheed_subscription` — `<subscription_id>:<control_version>` changed;
//! * `sheed_assignments` — a node's assignment set changed.
//!
//! Every master process listens and pushes fresh snapshots to its connected
//! nodes, which gives cross-process broadcast during handoff.

use std::collections::BTreeMap;

use muv::MasterKey;
use sheed_billing::{
    BillingError, ChargeReport, ProviderOrder, RedemptionRecord, Subscription,
    SubscriptionSnapshot, verify_claim,
};
use sheed_id::Id;
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions, PgRow, Postgres};
use sqlx::{Row, Transaction};

pub const SUBSCRIPTION_CHANNEL: &str = "sheed_subscription";
pub const ASSIGNMENTS_CHANNEL: &str = "sheed_assignments";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlx error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("snapshot codec error: {0}")]
    Codec(#[from] postcard::Error),
    #[error("billing error: {0}")]
    Billing(#[from] BillingError),
    #[error("corrupt persisted state: {0}")]
    Corrupt(&'static str),
    #[error("account {0} does not exist")]
    NoSuchAccount(u64),
    #[error("authentication error: {0}")]
    Auth(String),
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("invalid machine id: {0}")]
    InvalidId(String),
    #[error("subscription {0} does not exist")]
    UnknownSubscription(u64),
}

#[derive(Debug, Clone)]
pub struct PersistedSubscription {
    pub id: u64,
    pub subscription: Subscription,
    pub control_version: i64,
    pub next_event_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct AssignmentJob {
    pub id: u64,
    pub subscription_id: u64,
    pub node_ids: Vec<Id>,
    pub status: String,
    pub created_at: u64,
    pub applied_at: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct PersistedMaster {
    pub subscriptions: Vec<PersistedSubscription>,
    pub assignments: Vec<(Id, u64)>,
}

#[derive(Debug, Clone, Copy)]
pub struct ReportUpdate {
    pub subscription_id: u64,
    pub bytes: u64,
}

#[derive(Debug)]
pub struct AppliedReport {
    pub subscription_id: u64,
    pub subscription: Subscription,
    pub control_version: i64,
    pub charge: ChargeReport,
}

#[derive(Debug)]
pub enum ReportApply {
    Applied(AppliedReport),
    UnknownSubscription(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemTarget {
    Bootstrap,
    TopUp(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemOutcome {
    Bootstrapped,
    ToppedUp,
    AlreadyRedeemed,
}

#[derive(Debug)]
pub struct RedeemResult {
    pub outcome: RedeemOutcome,
    pub subscription_id: u64,
    pub subscription: Subscription,
    pub control_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelPrincipal {
    pub user_id: u64,
    pub username: String,
    pub role: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NodeSummary {
    pub id: Id,
    pub revoked: bool,
    pub created_at: u64,
    pub last_seen_at: Option<u64>,
    pub cert_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct SubscriptionPage {
    pub items: Vec<SubscriptionSummary>,
    pub total: u64,
    pub next_cursor: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SubscriptionSummary {
    pub id: u64,
    pub control_version: i64,
    pub balance_centi: u64,
    pub active_package_id: Option<u64>,
    pub remaining_bytes: u64,
    pub packages: usize,
    pub last_event_at: u64,
}

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect(url)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Use an already-migrated pool (tests, embedded master).
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Create a listener for cross-process change notifications.
    pub async fn listener(&self) -> Result<PgListener, StoreError> {
        let mut listener = PgListener::connect_with(&self.pool).await?;
        listener
            .listen_all([SUBSCRIPTION_CHANNEL, ASSIGNMENTS_CHANNEL])
            .await?;
        Ok(listener)
    }

    /// Provision or rotate a node's token and certificate fingerprint.
    ///
    /// Only the SHA-256 token hash is stored. The fingerprint is the SHA-256
    /// of the node's client certificate DER.
    pub async fn upsert_node(
        &self,
        node_id: Id,
        token: &str,
        cert_fingerprint: [u8; 32],
        now: u64,
    ) -> Result<(), StoreError> {
        let token_hash = sha256(token.as_bytes());
        sqlx::query(
            "INSERT INTO nodes (id, token_hash, cert_fingerprint, revoked, created_at, last_seen_at)
             VALUES ($1, $2, $3, FALSE, $4, NULL)
             ON CONFLICT (id) DO UPDATE SET
                token_hash = EXCLUDED.token_hash,
                cert_fingerprint = EXCLUDED.cert_fingerprint,
                revoked = FALSE",
        )
        .bind(node_id.to_string())
        .bind(&token_hash[..])
        .bind(&cert_fingerprint[..])
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Revoke or restore a node. Returns whether the node exists.
    pub async fn set_node_revoked(&self, node_id: Id, revoked: bool) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE nodes SET revoked = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(revoked)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Verify a node token and client-certificate fingerprint.
    ///
    /// Returns `false` for a missing, revoked, or mismatched node. Comparisons
    /// are constant-time over the digests.
    pub async fn authenticate_node(
        &self,
        node_id: Id,
        token: &str,
        cert_fingerprint: &[u8; 32],
    ) -> Result<bool, StoreError> {
        use subtle::ConstantTimeEq;
        let row =
            sqlx::query("SELECT token_hash, cert_fingerprint, revoked FROM nodes WHERE id = $1")
                .bind(node_id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let revoked: bool = row.try_get("revoked")?;
        if revoked {
            return Ok(false);
        }
        let token_hash: Vec<u8> = row.try_get("token_hash")?;
        let stored_fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
        if token_hash.len() != 32 || stored_fingerprint.len() != 32 {
            return Err(StoreError::Corrupt("node auth digest has the wrong length"));
        }
        let expected = sha256(token.as_bytes());
        Ok(bool::from(
            expected.ct_eq(token_hash.as_slice())
                & cert_fingerprint
                    .as_slice()
                    .ct_eq(stored_fingerprint.as_slice()),
        ))
    }

    /// Record a successful node authentication for presence/audit.
    pub async fn touch_node(&self, node_id: Id, now: u64) -> Result<(), StoreError> {
        sqlx::query("UPDATE nodes SET last_seen_at = $2 WHERE id = $1")
            .bind(node_id.to_string())
            .bind(now_i64(now)?)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn node_revoked(&self, node_id: Id) -> Result<Option<bool>, StoreError> {
        let row = sqlx::query("SELECT revoked FROM nodes WHERE id = $1")
            .bind(node_id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| row.try_get::<bool, _>("revoked").map_err(StoreError::from))
            .transpose()
    }

    pub async fn owner_exists(&self) -> Result<bool, StoreError> {
        let row = sqlx::query("SELECT 1 FROM panel_users WHERE role = 'owner' LIMIT 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    pub async fn create_owner(
        &self,
        username: &str,
        password: &str,
        now: u64,
    ) -> Result<PanelPrincipal, StoreError> {
        let password_hash = hash_password(password)?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO panel_users (username, password_hash, role, created_at)
             VALUES ($1, $2, 'owner', $3)
             RETURNING id",
        )
        .bind(username)
        .bind(password_hash)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await
        .map_err(map_conflict("owner account already exists"))?;
        Ok(principal(u64_from_i64(id)?, username.to_owned(), "owner"))
    }

    /// Verify a username/password pair. Returns `None` for invalid credentials.
    pub async fn verify_login(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<PanelPrincipal>, StoreError> {
        let row = sqlx::query(
            "SELECT id, password_hash, role, disabled FROM panel_users WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let disabled: bool = row.try_get("disabled")?;
        if disabled {
            return Ok(None);
        }
        let password_hash: String = row.try_get("password_hash")?;
        if !verify_password(password, &password_hash)? {
            return Ok(None);
        }
        let id: i64 = row.try_get("id")?;
        let role: String = row.try_get("role")?;
        Ok(Some(principal(
            u64_from_i64(id)?,
            username.to_owned(),
            &role,
        )))
    }

    /// Create a bearer token. The raw value is returned once; only its hash is
    /// stored.
    pub async fn create_api_token(
        &self,
        user_id: u64,
        name: &str,
        now: u64,
    ) -> Result<String, StoreError> {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token = hex::encode(bytes);
        let hash = sha256(token.as_bytes());
        sqlx::query(
            "INSERT INTO api_tokens (user_id, token_hash, name, created_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(id_i64(user_id)?)
        .bind(&hash[..])
        .bind(name)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    pub async fn authenticate_api_token(
        &self,
        token: &str,
    ) -> Result<Option<PanelPrincipal>, StoreError> {
        let hash = sha256(token.as_bytes());
        let row = sqlx::query(
            "SELECT u.id, u.username, u.role
             FROM api_tokens t
             JOIN panel_users u ON u.id = t.user_id
             WHERE t.token_hash = $1 AND t.revoked = FALSE AND u.disabled = FALSE",
        )
        .bind(&hash[..])
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: i64 = row.try_get("id")?;
        let username: String = row.try_get("username")?;
        let role: String = row.try_get("role")?;
        let user_id = u64_from_i64(id)?;
        sqlx::query("UPDATE api_tokens SET last_used_at = $2 WHERE token_hash = $1")
            .bind(&hash[..])
            .bind(now_i64(unix_now())?)
            .execute(&self.pool)
            .await?;
        Ok(Some(principal(user_id, username, &role)))
    }

    pub async fn revoke_api_token(&self, token: &str) -> Result<bool, StoreError> {
        let hash = sha256(token.as_bytes());
        let result = sqlx::query("UPDATE api_tokens SET revoked = TRUE WHERE token_hash = $1")
            .bind(&hash[..])
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn list_nodes(&self) -> Result<Vec<NodeSummary>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, revoked, created_at, last_seen_at, cert_fingerprint
             FROM nodes ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("id")?;
                let revoked: bool = row.try_get("revoked")?;
                let created_at: i64 = row.try_get("created_at")?;
                let last_seen_at: Option<i64> = row.try_get("last_seen_at")?;
                let fingerprint: Vec<u8> = row.try_get("cert_fingerprint")?;
                Ok(NodeSummary {
                    id: parse_id(&id)?,
                    revoked,
                    created_at: u64_from_i64(created_at)?,
                    last_seen_at: last_seen_at.map(u64_from_i64).transpose()?,
                    cert_fingerprint: hex::encode(fingerprint),
                })
            })
            .collect()
    }

    pub async fn count_nodes(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(count)
    }

    pub async fn count_subscriptions(&self) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM subscriptions")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(count)
    }

    pub async fn list_subscriptions(
        &self,
        limit: usize,
    ) -> Result<Vec<SubscriptionSummary>, StoreError> {
        Ok(self.list_subscriptions_page(None, None, limit).await?.items)
    }

    /// Search and keyset-paginate subscriptions by id.
    pub async fn list_subscriptions_page(
        &self,
        query: Option<&str>,
        after: Option<u64>,
        limit: usize,
    ) -> Result<SubscriptionPage, StoreError> {
        let limit = limit.clamp(1, 1000) as i64;
        let pattern = query
            .filter(|value| !value.is_empty())
            .map(|value| format!("%{}%", escape_like(value)));
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at
             FROM subscriptions
             WHERE ($1::text IS NULL OR id::text ILIKE $1 ESCAPE '\\')
               AND ($2::bigint IS NULL OR id > $2)
             ORDER BY id
             LIMIT $3",
        )
        .bind(pattern.as_deref())
        .bind(after.map(id_i64).transpose()?)
        .bind(limit + 1)
        .fetch_all(&self.pool)
        .await?;

        let mut items = rows
            .iter()
            .map(|row| {
                let item = decode_subscription(row)?;
                Ok(SubscriptionSummary {
                    id: item.id,
                    control_version: item.control_version,
                    balance_centi: item.subscription.balance_centi(),
                    active_package_id: item.subscription.active().map(|package| package.id()),
                    remaining_bytes: item.subscription.estimated_remaining_bytes(),
                    packages: item.subscription.packages().len(),
                    last_event_at: item.subscription.last_event_at(),
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let has_more = items.len() as i64 > limit;
        if has_more {
            items.truncate(limit as usize);
        }
        let next_cursor = if has_more {
            items.last().map(|item| item.id)
        } else {
            None
        };
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM subscriptions
             WHERE ($1::text IS NULL OR id::text ILIKE $1 ESCAPE '\\')",
        )
        .bind(pattern.as_deref())
        .fetch_one(&self.pool)
        .await?;
        Ok(SubscriptionPage {
            items,
            total: u64_from_i64(total)?,
            next_cursor,
        })
    }

    /// Allocate the next machine-appointed subscription id.
    pub async fn next_subscription_id(&self) -> Result<u64, StoreError> {
        let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
            .fetch_one(&self.pool)
            .await?;
        u64_from_i64(id)
    }

    /// Insert a new subscription without overwriting an existing row.
    pub async fn insert_subscription(
        &self,
        subscription: &Subscription,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        let blob = postcard::to_stdvec(&subscription.snapshot())?;
        sqlx::query(
            "INSERT INTO subscriptions (id, control_version, state, next_event_at, updated_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id_i64(subscription.id())?)
        .bind(control_version)
        .bind(blob)
        .bind(next_event_at(subscription)?)
        .bind(now_i64(now)?)
        .execute(&self.pool)
        .await
        .map_err(map_conflict("subscription already exists"))?;
        Ok(())
    }

    /// Readiness probe: verifies that the pool can execute a trivial query.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn load_all(&self) -> Result<PersistedMaster, StoreError> {
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        let subscriptions = rows
            .iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, _>>()?;

        let rows = sqlx::query(
            "SELECT node_id, subscription_id FROM assignments ORDER BY node_id, subscription_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let assignments = rows
            .iter()
            .map(|row| {
                let node: String = row.try_get("node_id")?;
                let subscription: i64 = row.try_get("subscription_id")?;
                Ok((parse_id(&node)?, u64_from_i64(subscription)?))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;

        Ok(PersistedMaster {
            subscriptions,
            assignments,
        })
    }

    pub async fn load_subscription(
        &self,
        subscription_id: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let row = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_subscription).transpose()
    }

    pub async fn load_subscriptions(
        &self,
        subscription_ids: &[u64],
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        if subscription_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = subscription_ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1) ORDER BY id",
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, _>>()
    }

    /// Atomically activate a package on a locked subscription row.
    pub async fn activate(
        &self,
        subscription_id: u64,
        package: sheed_billing::Package,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.activate(package, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn credit(
        &self,
        subscription_id: u64,
        centi: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.credit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn debit(
        &self,
        subscription_id: u64,
        centi: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.debit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn burn(
        &self,
        subscription_id: u64,
        package_id: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.burn(package_id, effective)
        })
        .await
    }

    pub async fn void_package(
        &self,
        subscription_id: u64,
        package_id: u64,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.void_package(package_id, effective)
        })
        .await
    }

    pub async fn set_active_devices(
        &self,
        subscription_id: u64,
        devices: u32,
        now: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        self.update(subscription_id, now, |subscription, effective| {
            subscription.set_active_devices(devices, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_credit(
        &self,
        subscription_ids: &[u64],
        centi: u64,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.credit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_debit(
        &self,
        subscription_ids: &[u64],
        centi: u64,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.debit(centi, effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_activate(
        &self,
        subscription_ids: &[u64],
        package: sheed_billing::Package,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.activate(package.clone(), effective)?;
            Ok(true)
        })
        .await
    }

    pub async fn batch_set_active_devices(
        &self,
        subscription_ids: &[u64],
        devices: u32,
        now: u64,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        self.batch_update(subscription_ids, now, |subscription, effective| {
            subscription.set_active_devices(devices, effective)?;
            Ok(true)
        })
        .await
    }

    /// Apply one billing mutation to every selected subscription in a single
    /// transaction. Any error rolls the whole batch back.
    pub async fn batch_update<F>(
        &self,
        subscription_ids: &[u64],
        now: u64,
        mut change: F,
    ) -> Result<Vec<PersistedSubscription>, StoreError>
    where
        F: FnMut(&mut Subscription, u64) -> Result<bool, BillingError>,
    {
        let mut ids = subscription_ids.to_vec();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql_ids = ids
            .iter()
            .map(|id| id_i64(*id))
            .collect::<Result<Vec<_>, _>>()?;

        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at
             FROM subscriptions
             WHERE id = ANY($1)
             ORDER BY id
             FOR UPDATE",
        )
        .bind(&sql_ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut items = rows
            .iter()
            .map(decode_subscription)
            .collect::<Result<Vec<_>, StoreError>>()?;
        if items.len() != ids.len() {
            let existing: std::collections::BTreeSet<u64> =
                items.iter().map(|item| item.id).collect();
            let missing = ids
                .into_iter()
                .find(|id| !existing.contains(id))
                .unwrap_or_default();
            return Err(StoreError::UnknownSubscription(missing));
        }

        let mut changed = Vec::with_capacity(items.len());
        for item in &mut items {
            let effective = now.max(item.subscription.last_event_at());
            if change(&mut item.subscription, effective)? {
                item.control_version = item.control_version.saturating_add(1);
                item.next_event_at = next_event_at(&item.subscription)?;
                upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
                changed.push(item.clone());
            }
        }
        tx.commit().await?;
        Ok(changed)
    }

    async fn update<F>(
        &self,
        subscription_id: u64,
        now: u64,
        change: F,
    ) -> Result<Option<PersistedSubscription>, StoreError>
    where
        F: FnOnce(&mut Subscription, u64) -> Result<bool, BillingError>,
    {
        let mut tx = self.pool.begin().await?;
        let Some(mut item) = load_subscription_tx(&mut tx, subscription_id, true).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let effective = now.max(item.subscription.last_event_at());
        if !change(&mut item.subscription, effective)? {
            tx.commit().await?;
            return Ok(None);
        }
        item.control_version = item.control_version.saturating_add(1);
        item.next_event_at = next_event_at(&item.subscription)?;
        upsert_subscription(&mut tx, &item, now_i64(effective)?, true).await?;
        tx.commit().await?;
        Ok(Some(item))
    }

    pub async fn save_subscription(
        &self,
        subscription: &Subscription,
        control_version: i64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.save_subscriptions(&[(subscription.id(), subscription, control_version)], now)
            .await
    }

    pub async fn save_subscriptions(
        &self,
        states: &[(u64, &Subscription, i64)],
        now: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        for (id, subscription, control_version) in states {
            let persisted = PersistedSubscription {
                id: *id,
                subscription: (*subscription).clone(),
                control_version: *control_version,
                next_event_at: next_event_at(subscription)?,
            };
            upsert_subscription(&mut tx, &persisted, now_i64(now)?, true).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn assignments_for(&self, node_id: Id) -> Result<Vec<u64>, StoreError> {
        let rows = sqlx::query(
            "SELECT subscription_id FROM assignments WHERE node_id = $1 ORDER BY subscription_id",
        )
        .bind(node_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get("subscription_id")?;
                u64_from_i64(id)
            })
            .collect()
    }

    pub async fn nodes_for(&self, subscription_id: u64) -> Result<Vec<Id>, StoreError> {
        let rows = sqlx::query(
            "SELECT node_id FROM assignments WHERE subscription_id = $1 ORDER BY node_id",
        )
        .bind(id_i64(subscription_id)?)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id: String = row.try_get("node_id")?;
                parse_id(&id)
            })
            .collect()
    }

    pub async fn is_assigned(&self, node_id: Id, subscription_id: u64) -> Result<bool, StoreError> {
        let row =
            sqlx::query("SELECT 1 FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                .bind(node_id.to_string())
                .bind(id_i64(subscription_id)?)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.is_some())
    }

    pub async fn save_assignment(
        &self,
        node_id: Id,
        subscription_id: u64,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO assignments (node_id, subscription_id) VALUES ($1, $2)
             ON CONFLICT (node_id, subscription_id) DO NOTHING",
        )
        .bind(node_id.to_string())
        .bind(id_i64(subscription_id)?)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn save_assignments(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<usize, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        ensure_subscriptions_exist(&mut tx, &ids).await?;
        let mut applied = 0usize;
        for subscription_id in ids {
            let result = sqlx::query(
                "INSERT INTO assignments (node_id, subscription_id) VALUES ($1, $2)
                 ON CONFLICT (node_id, subscription_id) DO NOTHING",
            )
            .bind(node_id.to_string())
            .bind(id_i64(subscription_id)?)
            .execute(&mut *tx)
            .await?;
            applied += result.rows_affected() as usize;
        }
        if applied > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(applied)
    }

    pub async fn remove_assignments(
        &self,
        node_id: Id,
        subscription_ids: &[u64],
    ) -> Result<usize, StoreError> {
        let ids = sorted_ids(subscription_ids)?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let mut removed = 0usize;
        for subscription_id in ids {
            let result =
                sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                    .bind(node_id.to_string())
                    .bind(id_i64(subscription_id)?)
                    .execute(&mut *tx)
                    .await?;
            removed += result.rows_affected() as usize;
        }
        if removed > 0 {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn remove_assignment(
        &self,
        node_id: Id,
        subscription_id: u64,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let removed =
            sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                .bind(node_id.to_string())
                .bind(id_i64(subscription_id)?)
                .execute(&mut *tx)
                .await?;
        let removed = removed.rows_affected() > 0;
        if removed {
            notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    /// Queue an authoritative node assignment set for a subscription.
    pub async fn enqueue_assignment_job(
        &self,
        subscription_id: u64,
        node_ids: &[Id],
        now: u64,
    ) -> Result<AssignmentJob, StoreError> {
        let ids: Vec<String> = node_ids.iter().map(ToString::to_string).collect();
        let row = sqlx::query(
            "INSERT INTO assignment_jobs (subscription_id, node_ids, status, created_at)
             VALUES ($1, $2, 'pending', $3)
             RETURNING id, subscription_id, node_ids, status, created_at, applied_at, error",
        )
        .bind(id_i64(subscription_id)?)
        .bind(&ids)
        .bind(now_i64(now)?)
        .fetch_one(&self.pool)
        .await?;
        decode_assignment_job(&row)
    }

    pub async fn get_assignment_job(
        &self,
        job_id: u64,
    ) -> Result<Option<AssignmentJob>, StoreError> {
        let row = sqlx::query(
            "SELECT id, subscription_id, node_ids, status, created_at, applied_at, error
             FROM assignment_jobs WHERE id = $1",
        )
        .bind(id_i64(job_id)?)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(decode_assignment_job).transpose()
    }

    /// Apply pending assignment jobs in id order.
    ///
    /// The job row is locked with `SKIP LOCKED`, so multiple panels can drain
    /// the queue without applying the same change twice. Assignment rows are
    /// written in the same transaction as the job completion, and each changed
    /// node is notified so connected nodes receive the diff.
    pub async fn process_assignment_jobs(&self, now: u64) -> Result<usize, StoreError> {
        let mut processed = 0;
        while processed < 64 {
            let mut tx = self.pool.begin().await?;
            let row = sqlx::query(
                "SELECT id, subscription_id, node_ids FROM assignment_jobs
                 WHERE status = 'pending' ORDER BY id LIMIT 1
                 FOR UPDATE SKIP LOCKED",
            )
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                tx.commit().await?;
                break;
            };

            let job_id: i64 = row.try_get("id")?;
            let subscription_id: i64 = row.try_get("subscription_id")?;
            let node_ids: Vec<String> = row.try_get("node_ids")?;
            let desired = node_ids
                .iter()
                .map(|id| parse_id(id))
                .collect::<Result<std::collections::BTreeSet<_>, _>>()?;

            let current_rows =
                sqlx::query("SELECT node_id FROM assignments WHERE subscription_id = $1")
                    .bind(subscription_id)
                    .fetch_all(&mut *tx)
                    .await?;
            let current = current_rows
                .iter()
                .map(|row| {
                    let id: String = row.try_get("node_id")?;
                    parse_id(&id)
                })
                .collect::<Result<std::collections::BTreeSet<_>, _>>()?;

            for node_id in desired.difference(&current) {
                sqlx::query(
                    "INSERT INTO assignments (node_id, subscription_id) VALUES ($1, $2)
                     ON CONFLICT (node_id, subscription_id) DO NOTHING",
                )
                .bind(node_id.to_string())
                .bind(subscription_id)
                .execute(&mut *tx)
                .await?;
                notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
            }
            for node_id in current.difference(&desired) {
                sqlx::query("DELETE FROM assignments WHERE node_id = $1 AND subscription_id = $2")
                    .bind(node_id.to_string())
                    .bind(subscription_id)
                    .execute(&mut *tx)
                    .await?;
                notify(&mut tx, ASSIGNMENTS_CHANNEL, &node_id.to_string()).await?;
            }

            sqlx::query(
                "UPDATE assignment_jobs SET status = 'applied', applied_at = $2 WHERE id = $1",
            )
            .bind(job_id)
            .bind(now_i64(now)?)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            processed += 1;
        }
        Ok(processed)
    }

    /// Apply usage to one or more subscriptions in a single transaction.
    ///
    /// Rows are locked in ascending id order to avoid deadlocks between
    /// concurrent report batches.
    pub async fn apply_reports(
        &self,
        updates: &[ReportUpdate],
        now: u64,
    ) -> Result<Vec<ReportApply>, StoreError> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        let mut ids = updates
            .iter()
            .map(|update| id_i64(update.subscription_id))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();

        let mut tx = self.pool.begin().await?;
        for id in &ids {
            sqlx::query("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        }

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let mut persisted: BTreeMap<u64, PersistedSubscription> = BTreeMap::new();
        for row in &rows {
            let item = decode_subscription(row)?;
            persisted.insert(item.id, item);
        }

        let mut results = Vec::with_capacity(updates.len());
        for update in updates {
            let Some(item) = persisted.get_mut(&update.subscription_id) else {
                results.push(ReportApply::UnknownSubscription(update.subscription_id));
                continue;
            };
            let effective = now.max(item.subscription.last_event_at());
            let charge = item.subscription.advance(effective, update.bytes)?;
            item.control_version = item.control_version.saturating_add(1);
            item.next_event_at = next_event_at(&item.subscription)?;
            upsert_subscription(&mut tx, item, now_i64(effective)?, true).await?;
            results.push(ReportApply::Applied(AppliedReport {
                subscription_id: update.subscription_id,
                subscription: item.subscription.clone(),
                control_version: item.control_version,
                charge,
            }));
        }

        tx.commit().await?;
        Ok(results)
    }

    /// Process subscriptions whose next time event is due.
    ///
    /// `FOR UPDATE SKIP LOCKED` makes two master processes safe: each row is
    /// advanced by exactly one ticker. Only visible changes bump the control
    /// version and emit a notification.
    pub async fn tick_due(
        &self,
        now: u64,
        limit: usize,
    ) -> Result<Vec<PersistedSubscription>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_i = now_i64(now)?;
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id FROM subscriptions
             WHERE next_event_at IS NOT NULL AND next_event_at <= $1
             ORDER BY next_event_at, id
             LIMIT $2
             FOR UPDATE SKIP LOCKED",
        )
        .bind(now_i)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        let ids: Vec<i64> = rows.iter().map(|row| row.get("id")).collect();
        if ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        let rows = sqlx::query(
            "SELECT id, control_version, state, next_event_at FROM subscriptions
             WHERE id = ANY($1)",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;

        let mut changed = Vec::new();
        for row in &rows {
            let mut item = decode_subscription(row)?;
            let effective = now.max(item.subscription.last_event_at());
            let before = fingerprint(&item.subscription);
            item.subscription.advance(effective, 0)?;
            let visible = before != fingerprint(&item.subscription);
            if visible {
                item.control_version = item.control_version.saturating_add(1);
            }
            item.next_event_at = next_event_at(&item.subscription)?;
            upsert_subscription(&mut tx, &item, now_i64(effective)?, visible).await?;
            if visible {
                changed.push(item);
            }
        }

        tx.commit().await?;
        Ok(changed)
    }

    /// Atomically redeem a voucher and persist the resulting subscription.
    ///
    /// The uniqueness insert, package activation, and state save commit
    /// together. A crash cannot burn a voucher without granting the package.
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

        let (subscription_id, bootstrap) = match target {
            RedeemTarget::Bootstrap => {
                let id: i64 = sqlx::query_scalar("SELECT nextval('subscription_id_seq')")
                    .fetch_one(&mut *tx)
                    .await?;
                (u64_from_i64(id)?, true)
            }
            RedeemTarget::TopUp(id) => {
                let row = sqlx::query("SELECT id FROM subscriptions WHERE id = $1 FOR UPDATE")
                    .bind(id_i64(id)?)
                    .fetch_optional(&mut *tx)
                    .await?;
                if row.is_none() {
                    return Err(StoreError::NoSuchAccount(id));
                }
                (id, false)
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
        subscription.activate(verified.package, effective)?;
        control_version = control_version.saturating_add(1);

        let item = PersistedSubscription {
            id: subscription_id,
            next_event_at: next_event_at(&subscription)?,
            subscription,
            control_version,
        };
        upsert_subscription(&mut tx, &item, now_i, true).await?;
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

async fn finish_existing(
    mut tx: Transaction<'_, Postgres>,
    existing: RedemptionRecord,
    target: RedeemTarget,
    verified: &sheed_billing::VerifiedVoucher,
) -> Result<RedeemResult, StoreError> {
    let target_id = match target {
        RedeemTarget::Bootstrap => existing.subscription_id,
        RedeemTarget::TopUp(id) => id,
    };
    if existing.token != verified.token {
        return Err(BillingError::TokenMismatch.into());
    }
    if target_id != existing.subscription_id {
        return Err(BillingError::RedeemedElsewhere.into());
    }
    let persisted = load_subscription_tx(&mut tx, existing.subscription_id, false)
        .await?
        .ok_or(StoreError::Corrupt(
            "redemption points to a missing subscription",
        ))?;
    tx.commit().await?;
    Ok(RedeemResult {
        outcome: RedeemOutcome::AlreadyRedeemed,
        subscription_id: existing.subscription_id,
        subscription: persisted.subscription,
        control_version: persisted.control_version,
    })
}

async fn load_subscription_tx(
    tx: &mut Transaction<'_, Postgres>,
    subscription_id: u64,
    for_update: bool,
) -> Result<Option<PersistedSubscription>, StoreError> {
    let sql = if for_update {
        "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1 FOR UPDATE"
    } else {
        "SELECT id, control_version, state, next_event_at FROM subscriptions WHERE id = $1"
    };
    let row = sqlx::query(sql)
        .bind(id_i64(subscription_id)?)
        .fetch_optional(&mut **tx)
        .await?;
    row.as_ref().map(decode_subscription).transpose()
}

async fn get_redemption_tx(
    tx: &mut Transaction<'_, Postgres>,
    order: ProviderOrder,
) -> Result<Option<RedemptionRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT provider_id, order_id, subscription_id, token, redeemed_at
         FROM redemptions WHERE provider_id = $1 AND order_id = $2",
    )
    .bind(i32::from(order.provider_id))
    .bind(i64::from(order.order_id))
    .fetch_optional(&mut **tx)
    .await?;
    row.as_ref().map(decode_redemption).transpose()
}

fn decode_redemption(row: &sqlx::postgres::PgRow) -> Result<RedemptionRecord, StoreError> {
    let subscription_id: i64 = row.try_get("subscription_id")?;
    let token: Vec<u8> = row.try_get("token")?;
    let redeemed_at: i64 = row.try_get("redeemed_at")?;
    let provider_id: i32 = row.try_get("provider_id")?;
    let order_id: i64 = row.try_get("order_id")?;
    let token: [u8; muv::TOKEN_LEN] = token
        .try_into()
        .map_err(|_| StoreError::Corrupt("redemption token has the wrong length"))?;
    Ok(RedemptionRecord {
        key: ProviderOrder {
            provider_id: u16::try_from(provider_id)
                .map_err(|_| StoreError::Corrupt("provider id out of range"))?,
            order_id: u32::try_from(order_id)
                .map_err(|_| StoreError::Corrupt("order id out of range"))?,
        },
        subscription_id: u64_from_i64(subscription_id)?,
        token,
        redeemed_at: u64_from_i64(redeemed_at)?,
    })
}

fn decode_subscription(row: &sqlx::postgres::PgRow) -> Result<PersistedSubscription, StoreError> {
    let id: i64 = row.try_get("id")?;
    let control_version: i64 = row.try_get("control_version")?;
    let state: Vec<u8> = row.try_get("state")?;
    let next_event_at: Option<i64> = row.try_get("next_event_at")?;
    let id = u64_from_i64(id)?;
    let snapshot: SubscriptionSnapshot = postcard::from_bytes(&state)?;
    if snapshot.id != id {
        return Err(StoreError::Corrupt("snapshot id does not match its row"));
    }
    let subscription = Subscription::from_snapshot(snapshot)?;
    Ok(PersistedSubscription {
        id,
        subscription,
        control_version,
        next_event_at,
    })
}

async fn upsert_subscription(
    tx: &mut Transaction<'_, Postgres>,
    item: &PersistedSubscription,
    now: i64,
    notify_change: bool,
) -> Result<(), StoreError> {
    let blob = postcard::to_stdvec(&item.subscription.snapshot())?;
    sqlx::query(
        "INSERT INTO subscriptions (id, control_version, state, next_event_at, updated_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (id) DO UPDATE SET
            control_version = EXCLUDED.control_version,
            state = EXCLUDED.state,
            next_event_at = EXCLUDED.next_event_at,
            updated_at = EXCLUDED.updated_at",
    )
    .bind(id_i64(item.id)?)
    .bind(item.control_version)
    .bind(blob)
    .bind(item.next_event_at)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    if notify_change {
        notify(
            tx,
            SUBSCRIPTION_CHANNEL,
            &format!("{}:{}", item.id, item.control_version),
        )
        .await?;
    }
    Ok(())
}

async fn notify(
    tx: &mut Transaction<'_, Postgres>,
    channel: &str,
    payload: &str,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(channel)
        .bind(payload)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn decode_assignment_job(row: &PgRow) -> Result<AssignmentJob, StoreError> {
    let id: i64 = row.try_get("id")?;
    let subscription_id: i64 = row.try_get("subscription_id")?;
    let node_ids: Vec<String> = row.try_get("node_ids")?;
    let status: String = row.try_get("status")?;
    let created_at: i64 = row.try_get("created_at")?;
    let applied_at: Option<i64> = row.try_get("applied_at")?;
    let error: Option<String> = row.try_get("error")?;
    Ok(AssignmentJob {
        id: u64_from_i64(id)?,
        subscription_id: u64_from_i64(subscription_id)?,
        node_ids: node_ids
            .iter()
            .map(|id| parse_id(id))
            .collect::<Result<_, _>>()?,
        status,
        created_at: u64_from_i64(created_at)?,
        applied_at: applied_at.map(u64_from_i64).transpose()?,
        error,
    })
}

fn next_event_at(subscription: &Subscription) -> Result<Option<i64>, StoreError> {
    subscription
        .next_event(subscription.last_event_at())
        .map(|event| {
            i64::try_from(event).map_err(|_| StoreError::Corrupt("next event out of range"))
        })
        .transpose()
}

fn fingerprint(subscription: &Subscription) -> (Option<u64>, u64, u64) {
    (
        subscription.active().map(|package| package.id()),
        subscription.estimated_remaining_bytes(),
        subscription.balance_centi(),
    )
}

fn id_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt("id out of range"))
}

fn u64_from_i64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt("negative id or timestamp"))
}

fn now_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt("timestamp out of range"))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

fn permissions_for_role(role: &str) -> Vec<String> {
    let permissions: &[&str] = match role {
        "owner" => &["*"],
        "admin" => &[
            "subscriptions.read",
            "subscriptions.write",
            "vouchers.write",
            "nodes.read",
            "nodes.write",
            "system.read",
        ],
        "viewer" => &["subscriptions.read", "nodes.read", "system.read"],
        _ => &[],
    };
    permissions
        .iter()
        .map(|permission| (*permission).to_owned())
        .collect()
}

fn principal(user_id: u64, username: String, role: &str) -> PanelPrincipal {
    PanelPrincipal {
        user_id,
        username,
        role: role.to_owned(),
        permissions: permissions_for_role(role),
    }
}

fn hash_password(password: &str) -> Result<String, StoreError> {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| StoreError::Auth(error.to_string()))
}

fn verify_password(password: &str, hash: &str) -> Result<bool, StoreError> {
    use argon2::password_hash::PasswordHash;
    use argon2::{Argon2, PasswordVerifier};
    let parsed = PasswordHash::new(hash).map_err(|error| StoreError::Auth(error.to_string()))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

fn map_conflict(message: &'static str) -> impl FnOnce(sqlx::Error) -> StoreError {
    move |error| {
        if error
            .as_database_error()
            .is_some_and(|error| error.is_unique_violation())
        {
            StoreError::Conflict(message)
        } else {
            StoreError::Sqlx(error)
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sorted_ids(values: &[u64]) -> Result<Vec<u64>, StoreError> {
    let mut ids = values.to_vec();
    ids.sort_unstable();
    ids.dedup();
    for id in &ids {
        id_i64(*id)?;
    }
    Ok(ids)
}

async fn ensure_subscriptions_exist(
    tx: &mut Transaction<'_, sqlx::Postgres>,
    ids: &[u64],
) -> Result<(), StoreError> {
    let sql_ids = ids
        .iter()
        .map(|id| id_i64(*id))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = sqlx::query("SELECT id FROM subscriptions WHERE id = ANY($1)")
        .bind(&sql_ids)
        .fetch_all(&mut **tx)
        .await?;
    let existing: std::collections::BTreeSet<u64> = rows
        .iter()
        .map(|row| u64_from_i64(row.get::<i64, _>("id")))
        .collect::<Result<_, _>>()?;
    if let Some(missing) = ids.iter().find(|id| !existing.contains(id)) {
        return Err(StoreError::UnknownSubscription(*missing));
    }
    Ok(())
}

fn parse_id(value: &str) -> Result<Id, StoreError> {
    sheed_id::parse(value).map_err(|error| StoreError::InvalidId(error.to_string()))
}

fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}
