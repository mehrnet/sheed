//! Deterministic billing core for sheed.
//!
//! The crate is pure: no wall clock, no database, no network. A caller supplies
//! Unix timestamps and byte deltas, and the engine decides which quota is
//! charged and when the next decision boundary is.
//!
//! The two governing rules:
//!
//! 1. A quota is selected by `(priority, expires_at, activation_seq)`.
//! 2. Calendar validity is independent of the daily consumption window; the
//!    quota ends at whichever comes first: validity or quota.
//!
//! See `docs/billing.md` for the full specification.

pub mod error;
pub mod legacy;
pub mod node;
pub mod quota;
pub mod redemption;
pub mod snapshot;
pub mod state;
pub mod throttle;
pub mod time;

pub use error::BillingError;
pub use legacy::LegacyQuotaV1;
pub use node::{NodeEstimate, NodeReport, SoftSnapshot};
pub use quota::{
    BillingMode, CONTRACT_ID, GB, MAX_DURATION_HOURS, ORDER_OPTS_LEN, PRODUCT_PLAN_CONTRACT_ID,
    Quota,
};
pub use redemption::{
    ClaimedQuota, InMemoryRedemptionStore, MAX_CLAIM_WINDOW_HOURS, ProviderOrder, RedemptionRecord,
    RedemptionStore, StoreResult, VerifiedVoucher, claim, verify_claim, voucher_token_hash,
};
pub use snapshot::{QuotaSnapshot, SNAPSHOT_VERSION, SubscriptionSnapshot};
pub use state::{ChargeEntry, ChargeReport, QuotaState, Subscription};
pub use throttle::{ThrottlePolicy, ThrottleTier};
pub use time::Schedule;
