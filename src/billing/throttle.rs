//! Dynamic near-exhaustion throttling.
//!
//! The engine only computes a target rate from the *remaining* bytes; the node
//! applies it to the kernel meter/rate limiter. Tiers are absolute byte
//! thresholds in the active quota's remaining space.

use crate::billing::error::BillingError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThrottleTier {
    /// Apply this rate when remaining bytes are at most this value.
    pub remaining_at_most_bytes: u64,
    /// Bits per second. 0 means blocked.
    pub rate_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThrottlePolicy {
    pub full_rate_bps: u64,
    tiers: Vec<ThrottleTier>,
}

impl ThrottlePolicy {
    pub fn new(full_rate_bps: u64, mut tiers: Vec<ThrottleTier>) -> Result<Self, BillingError> {
        tiers.sort_by_key(|t| t.remaining_at_most_bytes);
        for t in &tiers {
            if t.remaining_at_most_bytes == 0 {
                return Err(BillingError::InvalidThrottleTier);
            }
        }
        for pair in tiers.windows(2) {
            if pair[0].remaining_at_most_bytes == pair[1].remaining_at_most_bytes {
                return Err(BillingError::InvalidThrottleTier);
            }
            // More remaining must never mean a slower rate.
            if pair[0].rate_bps > pair[1].rate_bps {
                return Err(BillingError::InvalidThrottleTier);
            }
        }
        if let Some(last) = tiers.last()
            && last.rate_bps > full_rate_bps
        {
            return Err(BillingError::InvalidThrottleTier);
        }
        Ok(Self {
            full_rate_bps,
            tiers,
        })
    }

    /// A practical default: full above 1 GiB, then gradually down to a hard
    /// stop at zero. The node can override this from its config.
    pub fn default_policy() -> Self {
        Self::new(
            1_000_000_000,
            vec![
                ThrottleTier {
                    remaining_at_most_bytes: 64 * 1024 * 1024,
                    rate_bps: 1_000_000,
                },
                ThrottleTier {
                    remaining_at_most_bytes: 256 * 1024 * 1024,
                    rate_bps: 10_000_000,
                },
                ThrottleTier {
                    remaining_at_most_bytes: 1024 * 1024 * 1024,
                    rate_bps: 100_000_000,
                },
            ],
        )
        .expect("default throttle tiers are valid")
    }

    pub fn rate_for(&self, remaining_bytes: u64) -> u64 {
        if remaining_bytes == 0 {
            return 0;
        }
        for tier in &self.tiers {
            if remaining_bytes <= tier.remaining_at_most_bytes {
                return tier.rate_bps;
            }
        }
        self.full_rate_bps
    }

    pub fn tiers(&self) -> &[ThrottleTier] {
        &self.tiers
    }
}

#[cfg(test)]
mod tests;
