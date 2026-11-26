//! Privileged kernel-routing smoke test.
//!
//! Run inside a throwaway network namespace on a host with `nft`, `tc`, and
//! the required kernel modules:
//!
//! ```text
//! scripts/verify-kernel-live.sh
//! ```

use std::collections::BTreeSet;
use std::net::IpAddr;

use sheed_node::kernel::{
    KernelAccounting, KernelDesired, KernelRouter, MarkRoute, OUTBOUND_TABLE_BASE, OutboundLink,
    RouteTarget, SourceMark,
};
use sheed_node::shaper::{KernelShaper, ShapeSpec};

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
    println!("cleanup: ok");
    Ok(())
}
