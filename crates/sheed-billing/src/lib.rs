//! Deterministic billing core for sheed.
//!
//! The crate is pure: no wall clock, no database, no network. A caller supplies
//! Unix timestamps and byte deltas, and the engine decides which package is
//! charged, how much balance is drained, and when the next decision boundary
//! is.
//!
//! The two governing rules:
//!
//! 1. A package is selected by `(priority, expires_at, activation_seq)`.
//! 2. Calendar validity is independent of the daily consumption window; the
//!    package ends at whichever comes first: validity, quota, or (for a
//!    roaming pass) balance.
//!
//! See `docs/billing.md` for the full specification.

pub mod error;
pub mod node;
pub mod package;
pub mod redemption;
pub mod snapshot;
pub mod state;
pub mod throttle;
pub mod time;

pub use error::BillingError;
pub use node::{NodeEstimate, NodeReport, SoftSnapshot};
pub use package::{Amount, CONTRACT_ID, GB, MAX_DURATION_HOURS, ORDER_OPTS_LEN, Package};
pub use redemption::{
    ClaimedPackage, InMemoryRedemptionStore, MAX_CLAIM_WINDOW_HOURS, ProviderOrder,
    RedemptionRecord, RedemptionStore, StoreResult, VerifiedVoucher, claim, verify_claim,
};
pub use snapshot::{PackageSnapshot, SNAPSHOT_VERSION, SubscriptionSnapshot};
pub use state::{
    ChargeEntry, ChargeReport, PackageState, Subscription, affordable_bytes, roaming_cost,
};
pub use throttle::{ThrottlePolicy, ThrottleTier};
pub use time::Schedule;
