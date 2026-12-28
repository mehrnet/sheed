//! Node data-plane executor.
//!
//! Combines ingress rendering with the kernel routing layer. The panel sends a
//! complete [`NodePolicy`]; this module renders the protocol configs, maps
//! subscription marks to outbound tables, and feeds tunnel source IPs into the
//! nftables mark map.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::control::node::ThrottleSink;
use crate::control::{
    AccessObservationAck, AccessObservationBatch, InboundSet, MAX_METRICS_BATCH, MetricRollup,
    MetricsBatch, NodeHealth, NodeMetrics, NodePolicy, RouteMetrics,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::node::config::NodeInstance;
use crate::node::data_plane::{DesiredState, Projection, write_atomic};
use crate::node::kernel::{
    KernelAccounting, KernelDesired, KernelRouter, RouteTarget, is_proxy_mark,
};
use crate::node::metrics::{MetricSample, MetricsStore};
use crate::node::planner::{
    burst_bytes, fail_closed_desired, merge_retired_sources, plan_kernel_policy,
};
use crate::node::shaper::{KernelShaper, ShapeSpec, ShapeStats};

pub use crate::node::planner::kernel_desired;

/// Owns the local data plane for one node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorStatus {
    pub node_id: String,
    pub policy_generation: u64,
    pub updated_at: u64,
    pub inbounds: usize,
    pub outbounds: usize,
    pub routes: usize,
    pub blackholes: usize,
    pub kernel_routes: usize,
    pub kernel_sources: usize,
    pub shaped_marks: usize,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct ApplyFailure {
    kernel: Option<anyhow::Error>,
    data_plane: Option<anyhow::Error>,
}

impl ApplyFailure {
    fn message(&self) -> String {
        match (&self.kernel, &self.data_plane) {
            (Some(kernel), Some(data_plane)) => {
                format!("kernel routing: {kernel:#}; data plane: {data_plane:#}")
            }
            (Some(kernel), None) => format!("kernel routing: {kernel:#}"),
            (None, Some(data_plane)) => format!("data plane: {data_plane:#}"),
            (None, None) => "unknown apply failure".to_owned(),
        }
    }
}

pub struct NodeExecutor {
    node_id: String,
    node_id_value: crate::id::Id,
    projection: Option<Projection>,
    router: Option<KernelRouter>,
    accounting: Option<KernelAccounting>,
    shaper: Option<KernelShaper>,
    metrics: Option<MetricsStore>,
    observations: Option<crate::node::observations::ObservationStore>,
    next_observation_persist_ms: u64,
    last_observation_prune: u64,
    route_subscriptions: BTreeMap<u64, u64>,
    meter_routes: Arc<Mutex<BTreeMap<u64, u64>>>,
    shape_targets: BTreeMap<u64, String>,
    shape_rates: BTreeMap<u64, u64>,
    retired_sources: BTreeMap<IpAddr, Instant>,
    metrics_seq: u64,
    metrics_cursor: Option<MetricRollup>,
    status_path: PathBuf,
    /// Last kernel state that applied successfully, used to fail closed.
    last_desired: Option<KernelDesired>,
    /// Policy to retry after a failed apply, and when (Unix seconds).
    retry_policy: Option<NodePolicy>,
    retry_at: u64,
    last_apply_ms: u32,
    last_blackholed: u32,
    bulk_assignments: bool,
}

impl NodeExecutor {
    /// Build the executor when the node has a data plane or kernel routing.
    pub fn new(instance: &NodeInstance, node_id: crate::id::Id) -> Result<Option<Self>> {
        let projection = Projection::new(instance, node_id)?;
        let router = if instance.config.data_plane.kernel_routing && projection.is_some() {
            Some(KernelRouter::new())
        } else {
            None
        };
        if projection.is_none() && router.is_none() {
            return Ok(None);
        }
        let accounting = if router.is_some() {
            Some(KernelAccounting::new())
        } else {
            None
        };
        let shaper = if router.is_some() {
            Some(KernelShaper::new())
        } else {
            None
        };
        let metrics = if router.is_some() {
            Some(MetricsStore::open(&instance.metrics_path())?)
        } else {
            None
        };
        let observations = if projection.is_some() {
            Some(crate::node::observations::ObservationStore::open(
                &instance.observations_path(),
            )?)
        } else {
            None
        };
        Ok(Some(Self {
            node_id: node_id.to_string(),
            node_id_value: node_id,
            projection,
            router,
            accounting,
            shaper,
            metrics,
            observations,
            next_observation_persist_ms: 0,
            last_observation_prune: 0,
            route_subscriptions: BTreeMap::new(),
            meter_routes: Arc::new(Mutex::new(BTreeMap::new())),
            shape_targets: BTreeMap::new(),
            shape_rates: BTreeMap::new(),
            retired_sources: BTreeMap::new(),
            metrics_seq: 0,
            metrics_cursor: None,
            status_path: instance.executor_status_path(),
            last_desired: None,
            retry_policy: None,
            retry_at: 0,
            last_apply_ms: 0,
            last_blackholed: 0,
            bulk_assignments: false,
        }))
    }

    pub fn last_good(&self) -> Option<&DesiredState> {
        self.projection.as_ref().and_then(Projection::last_good)
    }

    /// Shared fwmark-to-subscription map for kernel-derived usage metering.
    /// `None` when this node does not manage kernel routing.
    pub fn meter_routes(&self) -> Option<Arc<Mutex<BTreeMap<u64, u64>>>> {
        self.router.as_ref().map(|_| self.meter_routes.clone())
    }

    /// Per-subscription WG/OpenVPN counters for the node meter.
    pub fn tunnel_usage(&self) -> Option<Arc<Mutex<BTreeMap<u64, u64>>>> {
        self.projection
            .as_ref()
            .map(crate::node::data_plane::Projection::tunnel_usage)
    }

    /// Shared per-subscription usage from the native SOCKS5/HTTP listeners.
    pub fn proxy_usage(&self) -> Option<crate::node::shadowsocks_stats::SharedUsage> {
        self.projection
            .as_ref()
            .map(crate::node::data_plane::Projection::proxy_usage)
    }

    pub fn observation_tracker(&self) -> Option<crate::node::observations::ObservationTracker> {
        self.projection
            .as_ref()
            .map(crate::node::data_plane::Projection::observation_tracker)
    }

    fn persist_observations(&mut self, now_ms: u64) {
        if now_ms < self.next_observation_persist_ms {
            return;
        }
        self.next_observation_persist_ms = now_ms.saturating_add(5_000);
        let Some(store) = self.observations.as_mut() else {
            return;
        };
        let Some(projection) = self.projection.as_ref() else {
            return;
        };
        let tracker = projection.observation_tracker();
        if let Err(error) = store.persist(&tracker) {
            eprintln!("recording access observations: {error:#}");
        }
        let now_secs = now_ms / 1000;
        if now_secs.saturating_sub(self.last_observation_prune) >= 3_600 {
            self.last_observation_prune = now_secs;
            if let Err(error) = store.prune(now_secs) {
                eprintln!("pruning access observations: {error:#}");
            }
        }
    }

    /// Duration of the last apply and the number of blackholed routes.
    pub fn last_apply(&self) -> (u32, u32) {
        (self.last_apply_ms, self.last_blackholed)
    }

    pub fn apply_policy(&mut self, policy: &NodePolicy) -> Result<()> {
        let started = Instant::now();
        let mut status = ExecutorStatus {
            node_id: self.node_id.clone(),
            policy_generation: policy.generation,
            updated_at: unix_time(),
            inbounds: policy.inbounds.len(),
            outbounds: policy.outbounds.len(),
            routes: policy.routes.len(),
            blackholes: policy.routes.iter().filter(|route| route.blackhole).count(),
            kernel_routes: 0,
            kernel_sources: 0,
            shaped_marks: 0,
            last_error: None,
        };
        let result = self.apply_policy_inner(policy, &mut status);
        let mut error = None;
        match result {
            Ok(()) => self.retry_policy = None,
            Err(failure) => {
                let message = failure.message();
                let kernel_failure = failure.kernel.is_some();
                status.last_error = Some(if kernel_failure {
                    match self.engage_fail_closed(policy) {
                        Ok(true) => format!("{message}; fail-closed applied"),
                        Ok(false) => message.clone(),
                        Err(close) => format!("{message}; fail-closed failed: {close:#}"),
                    }
                } else {
                    message.clone()
                });
                // Keep trying: a transient failure must not leave the node
                // blackholed until the panel happens to resend. A data-plane
                // failure does not fail closed because the kernel routing
                // layer was still applied above.
                self.retry_policy = Some(policy.clone());
                self.retry_at = unix_time().saturating_add(30);
                error = Some(anyhow::anyhow!(message));
            }
        }
        if let Err(error) = self.write_status(&status) {
            eprintln!(
                "writing executor status {}: {error:#}",
                self.status_path.display()
            );
        }
        self.last_apply_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        self.last_blackholed = self
            .last_desired
            .as_ref()
            .map(|desired| {
                desired
                    .routes
                    .iter()
                    .filter(|route| route.target == RouteTarget::Blackhole)
                    .count() as u32
            })
            .unwrap_or(0);
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn apply_policy_inner(
        &mut self,
        policy: &NodePolicy,
        status: &mut ExecutorStatus,
    ) -> std::result::Result<(), ApplyFailure> {
        let mut failure = ApplyFailure::default();
        if let Some(projection) = &mut self.projection
            && let Err(error) = projection.apply_policy(policy)
        {
            failure.data_plane = Some(error);
        }
        if let Err(error) = self.apply_kernel_policy(policy, status) {
            failure.kernel = Some(error);
        }
        if failure.kernel.is_some() || failure.data_plane.is_some() {
            Err(failure)
        } else {
            Ok(())
        }
    }

    fn apply_kernel_policy(
        &mut self,
        policy: &NodePolicy,
        status: &mut ExecutorStatus,
    ) -> Result<()> {
        let Some(router) = &mut self.router else {
            return Ok(());
        };
        let mut plan = plan_kernel_policy(policy)?;
        let previous_sources = self
            .last_desired
            .as_ref()
            .map(|desired| desired.sources.clone())
            .unwrap_or_default();
        merge_retired_sources(
            &mut plan.desired,
            &previous_sources,
            &mut self.retired_sources,
            Instant::now(),
        );
        status.kernel_routes = plan.desired.routes.len();
        status.kernel_sources = plan.desired.sources.len();
        router
            .apply(&plan.desired)
            .context("applying kernel routing policy")?;
        self.last_desired = Some(plan.desired.clone());
        let marks: BTreeSet<u64> = plan
            .desired
            .routes
            .iter()
            .map(|route| route.fwmark)
            // Authenticated proxy usage comes from the listener's own
            // counters. A kernel counter for the proxy mark would be
            // added to the composite meter a second time.
            .filter(|mark| !is_proxy_mark(*mark))
            .collect();
        if let Some(accounting) = &mut self.accounting {
            accounting
                .apply(&marks)
                .context("applying kernel accounting rules")?;
        }
        self.route_subscriptions = plan.route_subscriptions;
        if let Ok(mut routes) = self.meter_routes.lock() {
            *routes = self.route_subscriptions.clone();
        }
        self.shape_targets = plan.shape_targets;
        self.shape_rates.retain(|subscription_id, _| {
            self.route_subscriptions
                .values()
                .any(|id| id == subscription_id)
        });
        match self.refresh_shaping() {
            Ok(shaped) => status.shaped_marks = shaped,
            Err(error) => {
                let error = format!("{error:#}");
                eprintln!("applying traffic shaping: {error}");
                status.last_error = Some(error);
            }
        }
        Ok(())
    }

    /// Drop every known mark to the blackhole table.
    ///
    /// A failed apply must not leave the previous, more permissive policy in
    /// place. Sources from the last good state are kept so packets still get
    /// marked and therefore dropped.
    fn engage_fail_closed(&mut self, policy: &NodePolicy) -> Result<bool> {
        let Some(last) = self.last_desired.clone() else {
            return Ok(false);
        };
        let Some(router) = &mut self.router else {
            return Ok(false);
        };
        let desired = fail_closed_desired(&last, policy);
        router
            .apply(&desired)
            .context("applying fail-closed policy")?;
        self.last_desired = Some(desired);
        self.route_subscriptions.clear();
        if let Ok(mut routes) = self.meter_routes.lock() {
            routes.clear();
        }
        Ok(true)
    }

    fn write_status(&self, status: &ExecutorStatus) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(status).context("encoding executor status")?;
        write_atomic(&self.status_path, &bytes, false)
    }

    fn refresh_shaping(&mut self) -> Result<usize> {
        let specs = self.shape_specs();
        let count = specs.len();
        let Some(shaper) = &mut self.shaper else {
            return Ok(0);
        };
        shaper.apply(&specs).context("applying traffic shaping")?;
        Ok(count)
    }

    fn shape_specs(&self) -> Vec<ShapeSpec> {
        let mut specs = Vec::new();
        for (mark, interface) in &self.shape_targets {
            let Some(subscription_id) = self.route_subscriptions.get(mark) else {
                continue;
            };
            let Some(rate_bps) = self.shape_rates.get(subscription_id).copied() else {
                continue;
            };
            specs.push(ShapeSpec {
                fwmark: *mark,
                interface: interface.clone(),
                rate_bps,
                burst_bytes: burst_bytes(rate_bps),
            });
        }
        specs
    }

    fn sample_metrics(&mut self, now_ms: u64) -> Option<NodeMetrics> {
        if let Some(policy) = self.retry_policy.clone()
            && now_ms / 1000 >= self.retry_at
        {
            let _ = self.apply_policy(&policy);
        }
        let counters = self.accounting.as_mut()?.snapshot().ok()?;
        let shape_stats: BTreeMap<u64, ShapeStats> = match self.shaper.as_mut() {
            Some(shaper) => match shaper.stats() {
                Ok(stats) => stats
                    .into_iter()
                    .map(|stats| (stats.fwmark, stats))
                    .collect(),
                Err(error) => {
                    eprintln!("reading traffic shaping counters: {error:#}");
                    BTreeMap::new()
                }
            },
            None => BTreeMap::new(),
        };
        let boot_id = self
            .metrics
            .as_ref()
            .map(|store| store.boot_id().to_owned())
            .unwrap_or_default();
        let routes = counters
            .iter()
            .filter_map(|counter| {
                let subscription_id = self.route_subscriptions.get(&counter.mark).copied()?;
                let shaped = shape_stats.get(&counter.mark);
                Some(RouteMetrics {
                    subscription_id,
                    fwmark: counter.mark,
                    rx_bytes: counter.rx_bytes,
                    tx_bytes: counter.tx_bytes,
                    rx_packets: counter.rx_packets,
                    tx_packets: counter.tx_packets,
                    drops: shaped.map(|stats| stats.drops).unwrap_or(0),
                })
            })
            .collect::<Vec<_>>();
        let health = node_health();
        let cores = self
            .projection
            .as_mut()
            .map(|projection| projection.core_metrics(now_ms))
            .unwrap_or_default();
        let mut samples = Vec::new();
        for core in &cores {
            for (metric, value) in [
                ("running", u64::from(core.running)),
                ("sessions", core.sessions),
                ("rx_bytes", core.rx_bytes),
                ("tx_bytes", core.tx_bytes),
                ("drops", core.drops),
                ("requests", core.requests),
                ("auth_failures", core.auth_failures),
            ] {
                samples.push(MetricSample {
                    scope: "core".into(),
                    key: core.core.clone(),
                    metric: metric.into(),
                    value,
                });
            }
        }
        for route in &routes {
            samples.push(MetricSample {
                scope: "route".into(),
                key: route.fwmark.to_string(),
                metric: "rx_bytes".into(),
                value: route.rx_bytes,
            });
            samples.push(MetricSample {
                scope: "route".into(),
                key: route.fwmark.to_string(),
                metric: "tx_bytes".into(),
                value: route.tx_bytes,
            });
            samples.push(MetricSample {
                scope: "route".into(),
                key: route.fwmark.to_string(),
                metric: "rx_packets".into(),
                value: route.rx_packets,
            });
            samples.push(MetricSample {
                scope: "route".into(),
                key: route.fwmark.to_string(),
                metric: "tx_packets".into(),
                value: route.tx_packets,
            });
            samples.push(MetricSample {
                scope: "route".into(),
                key: route.fwmark.to_string(),
                metric: "drops".into(),
                value: route.drops,
            });
            if let Some(shaped) = shape_stats.get(&route.fwmark) {
                samples.push(MetricSample {
                    scope: "route".into(),
                    key: route.fwmark.to_string(),
                    metric: "overlimits".into(),
                    value: shaped.overlimits,
                });
            }
        }
        for (metric, value) in [
            ("mem_used_bytes", health.mem_used_bytes),
            ("mem_total_bytes", health.mem_total_bytes),
            ("process_rss_bytes", health.process_rss_bytes),
            ("load1_centi", u64::from(health.load1_centi)),
            ("uptime_secs", health.uptime_secs),
        ] {
            samples.push(MetricSample {
                scope: "node".into(),
                key: self.node_id.clone(),
                metric: metric.into(),
                value,
            });
        }
        if let Some(store) = &mut self.metrics
            && let Err(error) = store.record(now_ms / 1000, &samples)
        {
            eprintln!("recording node metrics: {error:#}");
        }
        self.metrics_seq = self.metrics_seq.wrapping_add(1);
        Some(NodeMetrics {
            node_id: self.node_id_value,
            epoch: 0,
            boot_id,
            seq: self.metrics_seq,
            sampled_at: now_ms / 1000,
            health,
            cores,
            routes,
        })
    }
}

impl ThrottleSink for NodeExecutor {
    fn begin_control_session(&mut self) {
        // Metrics batches are acknowledged by the active control connection.
        // A new connection must replay everything after the durable upload
        // watermark instead of resuming from a cursor the old peer never
        // acknowledged.
        self.metrics_cursor = None;
        if let Some(store) = &mut self.observations {
            store.begin_session();
        }
    }

    fn apply(&mut self, subscription_id: u64, rate_bps: u64, enabled: bool) {
        if let Some(projection) = &mut self.projection {
            projection.apply(subscription_id, rate_bps, enabled);
        }
        if self.shaper.is_some() {
            self.shape_rates
                .insert(subscription_id, if enabled { rate_bps } else { 0 });
            if !self.bulk_assignments
                && let Err(error) = self.refresh_shaping()
            {
                eprintln!("applying traffic shaping: {error:#}");
            }
        }
    }

    fn assignments_begin(&mut self) {
        self.bulk_assignments = true;
        if let Some(projection) = &mut self.projection {
            projection.begin_assignments();
        }
    }

    fn assignments_end(&mut self) {
        if !self.bulk_assignments {
            return;
        }
        self.bulk_assignments = false;
        if let Some(projection) = &mut self.projection {
            projection.end_assignments();
        }
        if self.shaper.is_some()
            && let Err(error) = self.refresh_shaping()
        {
            eprintln!("applying traffic shaping: {error:#}");
        }
    }

    fn assigned(&mut self, subscription_id: u64) {
        if let Some(projection) = &mut self.projection {
            projection.assigned(subscription_id);
        }
    }

    fn unassigned(&mut self, subscription_id: u64) {
        if let Some(projection) = &mut self.projection {
            projection.unassigned(subscription_id);
        }
        if self.shaper.is_some()
            && self.shape_rates.remove(&subscription_id).is_some()
            && !self.bulk_assignments
            && let Err(error) = self.refresh_shaping()
        {
            eprintln!("applying traffic shaping: {error:#}");
        }
    }

    fn inbounds(&mut self, set: &InboundSet) {
        if let Some(projection) = &mut self.projection {
            projection.inbounds(set);
        }
    }

    fn metrics(&mut self, now_ms: u64) -> Option<NodeMetrics> {
        self.persist_observations(now_ms);
        self.sample_metrics(now_ms)
    }

    fn observation_batch(&mut self, now_ms: u64) -> Option<AccessObservationBatch> {
        self.persist_observations(now_ms);
        let store = self.observations.as_mut()?;
        match store.next_batch(self.node_id_value, now_ms / 1000) {
            Ok(batch) => batch,
            Err(error) => {
                eprintln!("preparing access observation batch: {error:#}");
                None
            }
        }
    }

    fn observation_uploaded(&mut self, ack: &AccessObservationAck) {
        if ack.node_id != self.node_id_value {
            return;
        }
        if let Some(store) = &mut self.observations
            && let Err(error) = store.acknowledge(ack)
        {
            eprintln!("acknowledging access observations: {error:#}");
        }
    }

    fn metrics_batch(&mut self, now_ms: u64) -> Option<MetricsBatch> {
        let store = self.metrics.as_ref()?;
        let after_minute = store.uploaded_minute().ok()?;
        let before_minute = now_ms / 1000 / 60;
        let cursor = self.metrics_cursor.as_ref().map(|sample| {
            (
                sample.minute,
                sample.scope.clone(),
                sample.key.clone(),
                sample.metric.clone(),
            )
        });
        let samples = store
            .pending_before_after(
                after_minute,
                before_minute,
                cursor.as_ref(),
                MAX_METRICS_BATCH,
            )
            .ok()?
            .into_iter()
            .map(|sample| MetricRollup {
                minute: sample.minute,
                scope: sample.scope,
                key: sample.key,
                metric: sample.metric,
                value: sample.value,
            })
            .collect::<Vec<_>>();
        if samples.is_empty() {
            // If the previous batch was saturated and the master only
            // acknowledged the safe prefix of minutes, resend the cursor
            // sample as a small confirmation batch so it can acknowledge the
            // final minute and clear the cursor.
            return self.metrics_cursor.clone().map(|sample| MetricsBatch {
                node_id: self.node_id_value,
                boot_id: store.boot_id().to_owned(),
                samples: vec![sample],
            });
        }
        let last = samples.last().cloned();
        self.metrics_cursor = last;
        Some(MetricsBatch {
            node_id: self.node_id_value,
            boot_id: store.boot_id().to_owned(),
            samples,
        })
    }

    fn metrics_uploaded(&mut self, through_minute: u64) {
        if let Some(store) = &mut self.metrics {
            match store.mark_uploaded(through_minute) {
                Ok(()) => {
                    if let Err(error) = store.prune(through_minute.saturating_add(1)) {
                        eprintln!("pruning uploaded node metrics: {error:#}");
                    }
                }
                Err(error) => {
                    eprintln!("recording metrics upload watermark: {error:#}");
                }
            }
        }
        if self
            .metrics_cursor
            .as_ref()
            .is_some_and(|sample| sample.minute <= through_minute)
        {
            self.metrics_cursor = None;
        }
    }
}

pub fn read_status(path: &Path) -> Result<Option<ExecutorStatus>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .with_context(|| format!("parsing {}", path.display()))
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn node_health() -> NodeHealth {
    let load1_centi = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|value| {
            value
                .split_whitespace()
                .next()
                .and_then(|load| load.parse::<f64>().ok())
        })
        .map(|load| (load * 100.0).min(f64::from(u32::MAX)) as u32)
        .unwrap_or(0);
    let (mem_total_bytes, mem_used_bytes) = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|value| {
            let mut total = 0u64;
            let mut available = 0u64;
            for line in value.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total = rest
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0)
                        .saturating_mul(1024);
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    available = rest
                        .split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<u64>().ok())
                        .unwrap_or(0)
                        .saturating_mul(1024);
                }
            }
            (total, total.saturating_sub(available))
        })
        .unwrap_or((0, 0));
    let process_rss_bytes = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|value| {
            value.lines().find_map(|line| {
                line.strip_prefix("VmRSS:").and_then(|rest| {
                    rest.split_whitespace()
                        .next()
                        .and_then(|value| value.parse::<u64>().ok())
                        .map(|kb| kb.saturating_mul(1024))
                })
            })
        })
        .unwrap_or(0);
    let uptime_secs = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|value| {
            value
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<f64>().ok())
        })
        .map(|value| value as u64)
        .unwrap_or(0);
    NodeHealth {
        load1_centi,
        mem_used_bytes,
        mem_total_bytes,
        process_rss_bytes,
        uptime_secs,
    }
}

#[cfg(test)]
mod tests;
