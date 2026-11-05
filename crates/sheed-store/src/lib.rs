//! Durable master state.
//!
//! SQLite (WAL) stores three things:
//!
//! * the exact [`Subscription`] engine state as a versioned postcard blob;
//! * node→subscription assignments;
//! * voucher redemptions, uniquely keyed by `(provider_id, order_id)`.
//!
//! Voucher redemption is a single `BEGIN IMMEDIATE` transaction: uniqueness,
//! account creation/top-up, package activation, and the saved subscription
//! state either all commit or none do. There is no window where a voucher is
//! burned without granting the package.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use muv::MasterKey;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sheed_billing::{
    BillingError, ProviderOrder, RedemptionRecord, Subscription, SubscriptionSnapshot, verify_claim,
};

pub const SCHEMA_VERSION: i64 = 1;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS subscriptions (
    id INTEGER PRIMARY KEY,
    control_version INTEGER NOT NULL,
    state BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS assignments (
    node_id INTEGER NOT NULL,
    subscription_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, subscription_id)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS redemptions (
    provider_id INTEGER NOT NULL,
    order_id INTEGER NOT NULL,
    subscription_id INTEGER NOT NULL,
    token BLOB NOT NULL CHECK (length(token) = 64),
    redeemed_at INTEGER NOT NULL,
    PRIMARY KEY (provider_id, order_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS redemptions_by_subscription
    ON redemptions(subscription_id);
"#;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("snapshot codec error: {0}")]
    Codec(#[from] postcard::Error),
    #[error("billing error: {0}")]
    Billing(#[from] BillingError),
    #[error("unsupported database schema version {0}")]
    UnsupportedSchema(i64),
    #[error("corrupt persisted state: {0}")]
    Corrupt(&'static str),
    #[error("account {0} does not exist")]
    NoSuchAccount(u64),
}

#[derive(Debug, Clone)]
pub struct PersistedSubscription {
    pub id: u64,
    pub subscription: Subscription,
    pub control_version: u64,
}

#[derive(Debug, Default)]
pub struct PersistedMaster {
    pub subscriptions: Vec<PersistedSubscription>,
    pub assignments: Vec<(u64, u64)>,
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
    pub control_version: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::initialize(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn)
    }

    fn initialize(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;

        let version: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match version {
            None => {
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)",
                    params![SCHEMA_VERSION.to_string()],
                )?;
            }
            Some(value) if value == SCHEMA_VERSION.to_string() => {}
            Some(value) => {
                return Err(StoreError::UnsupportedSchema(value.parse().unwrap_or(-1)));
            }
        }
        conn.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('next_subscription_id', '0')",
            [],
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Load every subscription and assignment.
    pub fn load(&self) -> Result<PersistedMaster, StoreError> {
        let conn = self.lock();
        let mut statement =
            conn.prepare("SELECT id, control_version, state FROM subscriptions ORDER BY id")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut subscriptions = Vec::new();
        for row in rows {
            let (id, control_version, blob) = row?;
            subscriptions.push(decode_subscription(id, control_version, &blob)?);
        }
        drop(statement);

        let mut statement = conn.prepare(
            "SELECT node_id, subscription_id FROM assignments ORDER BY node_id, subscription_id",
        )?;
        let assignments = statement
            .query_map([], |row| {
                let node = row.get::<_, i64>(0)?;
                let subscription = row.get::<_, i64>(1)?;
                Ok((node, subscription))
            })?
            .map(|row| {
                let (node, subscription) = row?;
                Ok((
                    sql_to_u64(node, "node id")?,
                    sql_to_u64(subscription, "subscription id")?,
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;

        Ok(PersistedMaster {
            subscriptions,
            assignments,
        })
    }

    pub fn load_subscription(
        &self,
        subscription_id: u64,
    ) -> Result<Option<PersistedSubscription>, StoreError> {
        let conn = self.lock();
        load_subscription_conn(&conn, subscription_id)
    }

    /// Persist one subscription and its control-plane snapshot version.
    pub fn save_subscription(
        &self,
        subscription: &Subscription,
        control_version: u64,
        now: u64,
    ) -> Result<(), StoreError> {
        self.save_subscriptions(&[(subscription.id(), subscription, control_version)], now)
    }

    /// Persist a batch atomically.
    pub fn save_subscriptions(
        &self,
        states: &[(u64, &Subscription, u64)],
        now: u64,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO subscriptions (id, control_version, state, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    control_version = excluded.control_version,
                    state = excluded.state,
                    updated_at = excluded.updated_at",
            )?;
            for (id, subscription, control_version) in states {
                save_subscription_tx(&mut statement, *id, subscription, *control_version, now)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_assignment(&self, node_id: u64, subscription_id: u64) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO assignments (node_id, subscription_id) VALUES (?1, ?2)",
            params![
                u64_to_sql(node_id, "node id")?,
                u64_to_sql(subscription_id, "subscription id")?
            ],
        )?;
        Ok(())
    }

    pub fn remove_assignment(&self, node_id: u64, subscription_id: u64) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM assignments WHERE node_id = ?1 AND subscription_id = ?2",
            params![
                u64_to_sql(node_id, "node id")?,
                u64_to_sql(subscription_id, "subscription id")?
            ],
        )?;
        Ok(())
    }

    pub fn get_redemption(
        &self,
        provider_id: u16,
        order_id: u32,
    ) -> Result<Option<RedemptionRecord>, StoreError> {
        let conn = self.lock();
        get_redemption_conn(&conn, provider_id, order_id)
    }

    /// Allocate a subscription id without granting anything. Exposed for tests
    /// and for admin flows; the redemption path allocates inside its
    /// transaction.
    pub fn next_subscription_id(&self) -> Result<u64, StoreError> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id = allocate_subscription_id(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    /// Atomically redeem a voucher and persist the resulting subscription.
    ///
    /// The voucher's claim window is enforced only for a *new* claim; replaying
    /// an already-redeemed voucher for its owning account stays idempotent.
    pub fn redeem(
        &self,
        key: &MasterKey,
        token: &str,
        target: RedeemTarget,
        now: u64,
    ) -> Result<RedeemResult, StoreError> {
        let verified = verify_claim(key, token)?;
        let order = verified.order();

        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(existing) = get_redemption_tx(&tx, order)? {
            let target_id = target_subscription(target, existing.subscription_id);
            if existing.token != verified.token {
                return Err(BillingError::TokenMismatch.into());
            }
            if target_id != existing.subscription_id {
                return Err(BillingError::RedeemedElsewhere.into());
            }
            let persisted = load_subscription_conn(&tx, existing.subscription_id)?.ok_or(
                StoreError::Corrupt("redemption points to a missing subscription"),
            )?;
            tx.commit()?;
            return Ok(RedeemResult {
                outcome: RedeemOutcome::AlreadyRedeemed,
                subscription_id: existing.subscription_id,
                subscription: persisted.subscription,
                control_version: persisted.control_version,
            });
        }

        verified.verify_time(now)?;

        let (subscription_id, bootstrap) = match target {
            RedeemTarget::Bootstrap => (allocate_subscription_id(&tx)?, true),
            RedeemTarget::TopUp(id) => {
                if load_subscription_conn(&tx, id)?.is_none() {
                    return Err(StoreError::NoSuchAccount(id));
                }
                (id, false)
            }
        };

        let token_bytes = verified.token;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO redemptions
                (provider_id, order_id, subscription_id, token, redeemed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                i64::from(verified.provider_id),
                i64::from(verified.order_id),
                u64_to_sql(subscription_id, "subscription id")?,
                &token_bytes[..],
                u64_to_sql(now, "redemption time")?
            ],
        )?;
        if inserted == 0 {
            // A concurrent writer won the uniqueness race. Reconcile rather
            // than burning the token twice.
            let existing = get_redemption_tx(&tx, order)?
                .ok_or(StoreError::Corrupt("redemption disappeared"))?;
            let target_id = target_subscription(target, existing.subscription_id);
            if existing.token != token_bytes {
                return Err(BillingError::TokenMismatch.into());
            }
            if target_id != existing.subscription_id {
                return Err(BillingError::RedeemedElsewhere.into());
            }
            let persisted = load_subscription_conn(&tx, existing.subscription_id)?.ok_or(
                StoreError::Corrupt("redemption points to a missing subscription"),
            )?;
            tx.commit()?;
            return Ok(RedeemResult {
                outcome: RedeemOutcome::AlreadyRedeemed,
                subscription_id: existing.subscription_id,
                subscription: persisted.subscription,
                control_version: persisted.control_version,
            });
        }

        let persisted = load_subscription_conn(&tx, subscription_id)?;
        let (mut subscription, mut control_version) = match persisted {
            Some(persisted) => (persisted.subscription, persisted.control_version),
            None if bootstrap => (Subscription::new(subscription_id), 1),
            None => return Err(StoreError::NoSuchAccount(subscription_id)),
        };
        let now = now.max(subscription.last_event_at());
        subscription.advance(now, 0)?;
        subscription.activate(verified.package, now)?;
        control_version = control_version.saturating_add(1);

        {
            let mut statement = tx.prepare(
                "INSERT INTO subscriptions (id, control_version, state, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET
                    control_version = excluded.control_version,
                    state = excluded.state,
                    updated_at = excluded.updated_at",
            )?;
            save_subscription_tx(
                &mut statement,
                subscription_id,
                &subscription,
                control_version,
                now,
            )?;
        }
        tx.commit()?;

        Ok(RedeemResult {
            outcome: if bootstrap {
                RedeemOutcome::Bootstrapped
            } else {
                RedeemOutcome::ToppedUp
            },
            subscription_id,
            subscription,
            control_version,
        })
    }
}

fn target_subscription(target: RedeemTarget, existing: u64) -> u64 {
    match target {
        RedeemTarget::Bootstrap => existing,
        RedeemTarget::TopUp(id) => id,
    }
}

fn save_subscription_tx(
    statement: &mut rusqlite::Statement<'_>,
    id: u64,
    subscription: &Subscription,
    control_version: u64,
    now: u64,
) -> Result<(), StoreError> {
    let snapshot = subscription.snapshot();
    let blob = postcard::to_stdvec(&snapshot)?;
    statement.execute(params![
        u64_to_sql(id, "subscription id")?,
        u64_to_sql(control_version, "control version")?,
        blob,
        u64_to_sql(now, "updated_at")?
    ])?;
    Ok(())
}

fn load_subscription_conn(
    conn: &Connection,
    subscription_id: u64,
) -> Result<Option<PersistedSubscription>, StoreError> {
    let row = conn
        .query_row(
            "SELECT id, control_version, state FROM subscriptions WHERE id = ?1",
            params![u64_to_sql(subscription_id, "subscription id")?],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(id, control_version, blob)| decode_subscription(id, control_version, &blob))
        .transpose()
}

fn decode_subscription(
    id: i64,
    control_version: i64,
    blob: &[u8],
) -> Result<PersistedSubscription, StoreError> {
    let id = sql_to_u64(id, "subscription id")?;
    let control_version = sql_to_u64(control_version, "control version")?;
    let snapshot: SubscriptionSnapshot = postcard::from_bytes(blob)?;
    if snapshot.id != id {
        return Err(StoreError::Corrupt("snapshot id does not match its row"));
    }
    let subscription = Subscription::from_snapshot(snapshot)?;
    Ok(PersistedSubscription {
        id,
        subscription,
        control_version,
    })
}

fn allocate_subscription_id(tx: &Transaction<'_>) -> Result<u64, StoreError> {
    let value: String = tx.query_row(
        "SELECT value FROM meta WHERE key = 'next_subscription_id'",
        [],
        |row| row.get(0),
    )?;
    let next: u64 = value
        .parse()
        .map_err(|_| StoreError::Corrupt("invalid next_subscription_id"))?;
    let following = next
        .checked_add(1)
        .ok_or(StoreError::Corrupt("subscription id space exhausted"))?;
    tx.execute(
        "UPDATE meta SET value = ?1 WHERE key = 'next_subscription_id'",
        params![following.to_string()],
    )?;
    Ok(next)
}

fn get_redemption_conn(
    conn: &Connection,
    provider_id: u16,
    order_id: u32,
) -> Result<Option<RedemptionRecord>, StoreError> {
    let row = conn
        .query_row(
            "SELECT subscription_id, token, redeemed_at
             FROM redemptions WHERE provider_id = ?1 AND order_id = ?2",
            params![i64::from(provider_id), i64::from(order_id)],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(subscription_id, token, redeemed_at)| {
        let subscription_id = sql_to_u64(subscription_id, "subscription id")?;
        let redeemed_at = sql_to_u64(redeemed_at, "redemption time")?;
        let token: [u8; muv::TOKEN_LEN] = token
            .try_into()
            .map_err(|_| StoreError::Corrupt("redemption token has the wrong length"))?;
        Ok(RedemptionRecord {
            key: ProviderOrder {
                provider_id,
                order_id,
            },
            subscription_id,
            token,
            redeemed_at,
        })
    })
    .transpose()
}

fn get_redemption_tx(
    tx: &Transaction<'_>,
    order: ProviderOrder,
) -> Result<Option<RedemptionRecord>, StoreError> {
    get_redemption_conn(tx, order.provider_id, order.order_id)
}

fn u64_to_sql(value: u64, what: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Corrupt(what))
}

fn sql_to_u64(value: i64, what: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt(what))
}
