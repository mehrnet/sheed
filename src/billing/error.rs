//! Billing errors. Every failure is explicit; there are no silent fallbacks
//! in the hot accounting path.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BillingError {
    #[error("unsupported order_opts contract {0}")]
    UnsupportedContract(u8),
    #[error("product-plan voucher must be resolved from the voucher product catalog")]
    ProductPlanRequired,
    #[error("invalid order_opts: {0}")]
    InvalidOrderOpts(&'static str),
    #[error("invalid schedule")]
    InvalidSchedule,
    #[error("claim window exceeds one year")]
    ClaimWindowTooLong,
    #[error("voucher token is invalid: {0}")]
    Token(#[from] crate::muv::Error),
    #[error("voucher has already been redeemed")]
    AlreadyRedeemed,
    #[error("voucher has already been redeemed for another subscription")]
    RedeemedElsewhere,
    #[error("a different token already claimed this provider/order")]
    TokenMismatch,
    #[error("no eligible quota")]
    NoEligibleQuota,
    #[error("quota is not burnable")]
    NotBurnable,
    #[error("fixed billing cannot stack quotas")]
    FixedBillingNoStacking,
    #[error("fixed billing requires quota #0 only")]
    FixedQuotaInvariant,
    #[error("fixed quota #0 is burned")]
    FixedQuotaBurned,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("clock moved backwards")]
    ClockWentBackwards,
    #[error("invalid throttle tier (zero/duplicate threshold or non-monotonic rate)")]
    InvalidThrottleTier,
    #[error("unsupported subscription snapshot version {0}")]
    UnsupportedSnapshotVersion(u16),
    #[error("invalid subscription snapshot: {0}")]
    InvalidSnapshot(&'static str),
}
