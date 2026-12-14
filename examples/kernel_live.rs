//! Privileged kernel-routing smoke test.
//!
//! Run inside a throwaway network namespace on a host with `nft`, `tc`, and
//! the required kernel modules:
//!
//! ```text
//! scripts/verify-kernel-live.sh
//! ```

use std::collections::BTreeSet;
use std::fs;
use std::net::IpAddr;

use serde_json::json;
use sheed::control::{InboundSpec, InboundUser, NodePolicy, OutboundSpec, PolicyRoute};
use sheed::node::config::{Config, DataPlaneKind, NodeInstance};
use sheed::node::executor::NodeExecutor;
use sheed::node::kernel::{
    KernelAccounting, KernelDesired, KernelRouter, MarkRoute, OUTBOUND_TABLE_BASE, OutboundLink,
    RouteTarget, SourceMark,
};
use sheed::node::shaper::{KernelShaper, ShapeSpec};

/// Apply a policy whose protocol renderer fails and prove the kernel routing
/// layer still installs the user's mark. This is the regression that used to
/// blackhole every tunnel user when AmneziaWG failed to remove a peer.
fn failing_data_plane_keeps_kernel_routes(interface: &str) -> anyhow::Result<()> {
    let root = std::env::temp_dir().join(format!("sheed-kernel-live-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("state"))?;

    let mut config = Config::default();
    config.data_plane.kinds = vec![DataPlaneKind::Amneziawg, DataPlaneKind::Openvpn];
    config.data_plane.apply = false;
    config.data_plane.kernel_routing = true;
    let instance = NodeInstance {
        root: root.clone(),
        config_path: root.join("sheed-node.toml"),
        config,
    };
    let node_id = sheed::id::Id::from(7u128);
    let mut executor = NodeExecutor::new(&instance, node_id)?.expect("executor");
    let mark = 1_100_000u64;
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
                credentials: json!({ "allowed_ips": "10.99.0.3/32" }).to_string(),
            }],
        }],
        outbounds: vec![OutboundSpec {
            id: "live-wg".into(),
            name: "Live WG".into(),
            protocol: "wireguard".into(),
            enabled: true,
            settings: json!({ "device": interface }).to_string(),
        }],
        routes: vec![PolicyRoute {
            subscription_id: 42,
            fwmark: mark,
            inbound_id: None,
            outbound_id: "live-wg".into(),
            blackhole: false,
        }],
        groups: Vec::new(),
    };

    let error = executor
        .apply_policy(&policy)
        .expect_err("broken AmneziaWG must fail the data plane");
    assert!(
        format!("{error:#}").contains("data plane"),
        "unexpected error: {error:#}"
    );

    let rules = std::process::Command::new("ip")
        .args(["rule", "show"])
        .output()?;
    let rules = String::from_utf8_lossy(&rules.stdout);
    assert!(
        rules.contains("fwmark 0x10c8e0 lookup 1001"),
        "kernel route was not installed:\n{rules}"
    );
    assert!(
        !rules.contains("fwmark 0x10c8e0 lookup 1000"),
        "data-plane failure fail-closed the user:\n{rules}"
    );

    let sources = std::process::Command::new("nft")
        .args(["list", "map", "inet", "sheed", "source_marks"])
        .output()?;
    let sources = String::from_utf8_lossy(&sources.stdout);
    assert!(
        sources.contains("10.99.0.3"),
        "source mark was not installed:\n{sources}"
    );

    executor.apply_policy(&NodePolicy {
        node_id,
        epoch: 1,
        generation: 2,
        inbounds: Vec::new(),
        outbounds: Vec::new(),
        routes: Vec::new(),
        groups: Vec::new(),
    })?;
    let _ = fs::remove_dir_all(&root);
    println!("data-plane failure kept kernel routes: ok");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let interface = args.next().unwrap_or_else(|| "sheedtest0".to_owned());
    let mark = args
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(1_000_000);
    let source: IpAddr = args
        .next()
        .unwrap_or_else(|| "10.99.0.2".to_owned())
        .parse()?;
    let table = OUTBOUND_TABLE_BASE;

    let desired = KernelDesired {
        outbounds: vec![OutboundLink {
            id: "live".into(),
            table,
            interface: interface.clone(),
            gateway: None,
        }],
        routes: vec![MarkRoute {
            fwmark: mark,
            target: RouteTarget::Table(table),
        }],
        sources: vec![SourceMark {
            address: source,
            fwmark: mark,
        }],
        tunnels: Vec::new(),
    };

    let mut router = KernelRouter::new();
    println!("router apply: {:?}", router.apply(&desired)?);

    let mut accounting = KernelAccounting::new();
    accounting.apply(&BTreeSet::from([mark]))?;
    println!("accounting: {:?}", accounting.snapshot()?);

    let mut shaper = KernelShaper::new();
    println!(
        "shape apply: {:?}",
        shaper.apply(&[ShapeSpec {
            fwmark: mark,
            interface: interface.clone(),
            rate_bps: 1_000_000,
            burst_bytes: 32_000,
        }])?
    );
    println!("shape stats: {:?}", shaper.stats()?);

    router.apply(&KernelDesired::default())?;
    accounting.apply(&BTreeSet::new())?;
    shaper.apply(&[])?;
    failing_data_plane_keeps_kernel_routes(&interface)?;
    println!("cleanup: ok");
    Ok(())
}
