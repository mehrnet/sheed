use super::*;
use crate::control::{InboundSpec, InboundUser, OutboundSpec, PolicyRoute};
use crate::node::config::{Config, DataPlaneKind, NodeInstance};
use crate::node::kernel::OUTBOUND_TABLE_BASE;
use crate::node::wireguard_apply::{CommandOutput, CommandRunner, CommandSpec};
use serde_json::json;

struct RecordingRunner(Arc<Mutex<Vec<CommandSpec>>>);

impl CommandRunner for RecordingRunner {
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput> {
        self.0.lock().unwrap().push(spec.clone());
        Ok(CommandOutput {
            success: true,
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }
}

#[test]
fn data_plane_failure_still_applies_kernel_routes_without_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.data_plane.kinds = vec![DataPlaneKind::Amneziawg, DataPlaneKind::Openvpn];
    config.data_plane.apply = false;
    config.data_plane.kernel_routing = true;
    let instance = NodeInstance {
        root: dir.path().to_path_buf(),
        config_path: dir.path().join("sheed-node.toml"),
        config,
    };
    let node_id = crate::id::Id::from(7u128);
    let mut executor = NodeExecutor::new(&instance, node_id).unwrap().unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    executor.router = Some(KernelRouter::with_runner(Box::new(RecordingRunner(
        calls.clone(),
    ))));
    executor.accounting = None;
    executor.shaper = None;
    executor.metrics = None;

    let policy = NodePolicy {
        node_id,
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "awg-broken".into(),
            name: "awg-broken".into(),
            protocol: "amneziawg".into(),
            enabled: true,
            settings: json!({ "interface": {} }).to_string(),
            users: vec![InboundUser {
                subscription_id: 42,
                enabled: true,
                credentials: json!({ "allowed_ips": "10.66.0.2/32" }).to_string(),
            }],
        }],
        outbounds: vec![OutboundSpec {
            id: "wg-eu".into(),
            name: "WG EU".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({ "device": "wg0", "gateway": "10.0.0.1" }).to_string(),
        }],
        routes: vec![PolicyRoute {
            subscription_id: 42,
            fwmark: 1_000_000,
            inbound_id: None,
            outbound_id: "wg-eu".into(),
            blackhole: false,
        }],
        groups: Vec::new(),
    };

    let error = executor.apply_policy(&policy).unwrap_err();
    assert!(error.to_string().contains("data plane"), "{error:#}");
    let desired = executor
        .last_desired
        .as_ref()
        .expect("kernel policy must still be applied");
    assert!(desired.routes.iter().any(|route| {
        route.fwmark == 1_000_000 && route.target == RouteTarget::Table(OUTBOUND_TABLE_BASE)
    }));
    assert_eq!(executor.last_blackholed, 0);
    let calls = calls.lock().unwrap();
    assert!(
        calls.iter().any(|call| {
            call.program == "ip"
                && call.args == ["rule", "add", "fwmark", "1000000", "lookup", "1001"]
        }),
        "{calls:?}"
    );
}

#[test]
fn reconnect_replays_the_unacknowledged_metrics_batch() {
    use crate::control::node::ThrottleSink;
    use crate::node::metrics::{MetricSample, MetricsStore};

    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.data_plane.kinds = vec![DataPlaneKind::Wireguard];
    config.data_plane.apply = false;
    let instance = NodeInstance {
        root: dir.path().to_path_buf(),
        config_path: dir.path().join("sheed-node.toml"),
        config,
    };
    let mut executor = NodeExecutor::new(&instance, crate::id::Id::from(7u128))
        .unwrap()
        .unwrap();
    let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
    store
        .record(
            60,
            &[MetricSample {
                scope: "route".into(),
                key: "first".into(),
                metric: "rx_bytes".into(),
                value: 1,
            }],
        )
        .unwrap();
    store
        .record(
            120,
            &[MetricSample {
                scope: "route".into(),
                key: "second".into(),
                metric: "rx_bytes".into(),
                value: 2,
            }],
        )
        .unwrap();
    executor.metrics = Some(store);

    let first = executor.metrics_batch(180_000).expect("first batch");
    assert_eq!(first.samples.len(), 2);
    // The connection drops before MetricsAck. A new control session must
    // replay the entire unacknowledged range, not just the last cursor row.
    executor.begin_control_session();
    let replay = executor.metrics_batch(180_000).expect("replayed batch");
    assert_eq!(replay.samples.len(), 2, "{replay:?}");
    assert_eq!(replay.samples[0].key, "first");
    assert_eq!(replay.samples[1].key, "second");
    executor.metrics_uploaded(2);
    assert!(executor.metrics_batch(180_000).is_none());
}

#[test]
fn metrics_batch_cursor_pages_through_a_full_minute() {
    use crate::control::MAX_METRICS_BATCH;
    use crate::node::metrics::{MetricSample, MetricsStore};

    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.data_plane.kinds = vec![DataPlaneKind::Wireguard];
    config.data_plane.apply = false;
    let instance = NodeInstance {
        root: dir.path().to_path_buf(),
        config_path: dir.path().join("sheed-node.toml"),
        config,
    };
    let mut executor = NodeExecutor::new(&instance, crate::id::Id::from(7u128))
        .unwrap()
        .unwrap();
    let mut store = MetricsStore::open(&dir.path().join("state/metrics.db")).unwrap();
    let samples: Vec<_> = (0..=MAX_METRICS_BATCH)
        .map(|index| MetricSample {
            scope: "route".into(),
            key: format!("key-{index:05}"),
            metric: "rx_bytes".into(),
            value: index as u64,
        })
        .collect();
    store.record(60, &samples).unwrap();
    executor.metrics = Some(store);

    let first = executor.metrics_batch(120_000).expect("first batch");
    assert_eq!(first.samples.len(), MAX_METRICS_BATCH);
    assert_eq!(first.samples[0].key, "key-00000");
    // The master only acknowledges whole minutes, so a saturated first batch
    // leaves the watermark before minute 1 and the next poll resumes after the
    // cursor instead of dropping the remainder.
    executor.metrics_uploaded(0);
    let second = executor.metrics_batch(120_000).expect("remaining batch");
    assert_eq!(second.samples.len(), 1);
    assert_eq!(second.samples[0].key, format!("key-{MAX_METRICS_BATCH:05}"));
    executor.metrics_uploaded(1);
    assert!(executor.metrics_batch(120_000).is_none());
    // Acknowledged minute rollups are pruned from the local SQLite buffer so
    // metrics.db stays bounded across long-running nodes.
    assert!(
        executor
            .metrics
            .as_ref()
            .unwrap()
            .pending(0, 10)
            .unwrap()
            .is_empty()
    );
}
