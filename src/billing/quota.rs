//! Quota terms enforced by the billing engine.
//!
//! Data allowances are byte counts; `None` means unlimited data. Validity is
//! an absolute Unix timestamp; `None` means the quota never expires. The
//! voucher v1 token codec lives in [`crate::billing::legacy`] and is kept only
//! for backward-compatible redemption.

use serde::{Deserialize, Serialize};

use crate::billing::error::BillingError;
use crate::billing::time::Schedule;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingMode {
    #[default]
    Stacked,
    Fixed,
}

impl BillingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stacked => "stacked",
            Self::Fixed => "fixed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "stacked" => Ok(Self::Stacked),
            "fixed" => Ok(Self::Fixed),
            other => Err(format!(
                "invalid billing_mode `{other}`; expected `stacked` or `fixed`"
            )),
        }
    }
}

pub const CONTRACT_ID: u8 = 1;
/// Product-plan voucher contract: order_opts is reserved/zero and the quota
/// comes from the panel's voucher product catalog.
pub const PRODUCT_PLAN_CONTRACT_ID: u8 = 2;
pub const ORDER_OPTS_LEN: usize = 16;
/// 1 GiB, retained for legacy voucher conversion.
pub const GB: u64 = 1 << 30;
/// Legacy voucher validity cap, in hours.
pub const MAX_DURATION_HOURS: u16 = 8760;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    /// Prepaid data allowance in bytes; `None` means unlimited.
    pub bytes: Option<u64>,
    /// Absolute Unix expiry; `None` means the quota never expires.
    pub expires_at: Option<u64>,
    /// `None` means 24/7; `Some` restricts consumption to the window.
    pub schedule: Option<Schedule>,
    /// 0 = highest priority.
    pub priority: u8,
    /// Whether the user may burn the quota before its natural end.
    pub burnable: bool,
}

impl Quota {
    pub fn validate(&self) -> Result<(), BillingError> {
        if self.bytes == Some(0) {
            return Err(BillingError::InvalidOrderOpts("quota is zero"));
        }
        if self.expires_at == Some(0) {
            return Err(BillingError::InvalidOrderOpts("expiry is zero"));
        }
        if let Some(s) = &self.schedule
            && !s.validate()
        {
            return Err(BillingError::InvalidSchedule);
        }
        Ok(())
    }

    pub fn is_unlimited_bytes(&self) -> bool {
        self.bytes.is_none()
    }

    pub fn is_unlimited_expiry(&self) -> bool {
        self.expires_at.is_none()
    }

    /// Build a quota from a product-plan mapping at redemption time.
    /// `bytes = 0` means unlimited data. `validity_seconds = None` or `0`
    /// means the quota never expires.
    pub fn from_product_plan(bytes: u64, validity_seconds: Option<u64>, now: u64) -> Self {
        Self {
            bytes: (bytes > 0).then_some(bytes),
            expires_at: validity_seconds
                .filter(|seconds| *seconds > 0)
                .map(|seconds| now.saturating_add(seconds)),
            schedule: None,
            priority: 0,
            burnable: false,
        }
    }
}

#[cfg(test)]
mod tests;
