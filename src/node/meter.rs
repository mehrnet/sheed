//! Kernel-derived usage metering.
//!
//! Billing reads the same nftables per-mark counters that drive the metrics
//! pipeline, so core APIs and userspace counters can never disagree with the
//! data plane. Counters are refreshed at most once per second; the session
//! polls every subscription on each tick and would otherwise run `nft` per
//! subscription.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::control::Meter;

use crate::node::kernel::KernelAccounting;
use crate::node::shadowsocks_stats::SharedUsage;

const REFRESH_INTERVAL: Duration = Duration::from_millis(500);

pub struct KernelMeter {
    accounting: Option<KernelAccounting>,
    routes: Arc<Mutex<BTreeMap<u64, u64>>>,
    counters: BTreeMap<u64, u64>,
    last_refresh: Option<Instant>,
    warned: bool,
}

impl KernelMeter {
    pub fn new(routes: Arc<Mutex<BTreeMap<u64, u64>>>) -> Self {
        Self {
            accounting: Some(KernelAccounting::new()),
            routes,
            counters: BTreeMap::new(),
            last_refresh: None,
            warned: false,
        }
    }

    /// A node without kernel routing has no trusted traffic source.
    pub fn disabled() -> Self {
        Self {
            accounting: None,
            routes: Arc::new(Mutex::new(BTreeMap::new())),
            counters: BTreeMap::new(),
            last_refresh: None,
            warned: false,
        }
    }

    fn refresh(&mut self) {
        let Some(accounting) = &mut self.accounting else {
            return;
        };
        match accounting.snapshot() {
            Ok(counters) => {
                self.counters = counters
                    .into_iter()
                    .map(|counter| {
                        (
                            counter.mark,
                            counter.rx_bytes.saturating_add(counter.tx_bytes),
                        )
                    })
                    .collect();
                self.warned = false;
            }
            Err(error) => {
                if !self.warned {
                    eprintln!("reading kernel usage counters: {error:#}");
                    self.warned = true;
                }
            }
        }
    }
}

impl Meter for KernelMeter {
    fn sample(&mut self, subscription_id: u64) -> u64 {
        let due = self
            .last_refresh
            .is_none_or(|last| last.elapsed() >= REFRESH_INTERVAL);
        if due {
            self.refresh();
            self.last_refresh = Some(Instant::now());
        }
        let Ok(routes) = self.routes.lock() else {
            return 0;
        };
        routes
            .iter()
            .filter(|(_, id)| **id == subscription_id)
            .filter_map(|(mark, _)| self.counters.get(mark).copied())
            .fold(0u64, u64::saturating_add)
    }
}

/// Kernel counters plus shadowsocks-go per-user counters.
pub struct CompositeMeter {
    kernel: KernelMeter,
    /// Core-side per-user counters (Shadowsocks, Hysteria 2, ...).
    extra: Vec<SharedUsage>,
}

impl CompositeMeter {
    pub fn new(kernel: KernelMeter, extra: Vec<SharedUsage>) -> Self {
        Self { kernel, extra }
    }
}

impl Meter for CompositeMeter {
    fn sample(&mut self, subscription_id: u64) -> u64 {
        let kernel = self.kernel.sample(subscription_id);
        let extra = self
            .extra
            .iter()
            .filter_map(|usage| usage.lock().ok())
            .filter_map(|usage| usage.get(&subscription_id).copied())
            .fold(0u64, u64::saturating_add);
        kernel.saturating_add(extra)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_meter_reports_zero() {
        let mut meter = KernelMeter::disabled();
        assert_eq!(meter.sample(42), 0);
    }

    #[test]
    fn composite_meter_adds_shadowsocks_usage() {
        let usage = Arc::new(Mutex::new(BTreeMap::from([(42, 500)])));
        let mut meter = CompositeMeter::new(KernelMeter::disabled(), vec![usage]);
        assert_eq!(meter.sample(42), 500);
        assert_eq!(meter.sample(7), 0);
    }

    #[test]
    fn sums_all_marks_for_a_subscription() {
        let routes = Arc::new(Mutex::new(BTreeMap::from([
            (1_000_000, 42),
            (2_000_000, 42),
            (3_000_000, 7),
        ])));
        let mut meter = KernelMeter {
            accounting: None,
            routes,
            counters: BTreeMap::from([(1_000_000, 100), (2_000_000, 200), (3_000_000, 300)]),
            last_refresh: Some(Instant::now()),
            warned: false,
        };
        assert_eq!(meter.sample(42), 300);
        assert_eq!(meter.sample(7), 300);
        assert_eq!(meter.sample(99), 0);
    }
}
