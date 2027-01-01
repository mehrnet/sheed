//! Lightweight sheed data-plane node.
//!
//! A node is not a panel. It has no login, no action manifest, no user
//! database, and no authority over subscriptions. It dials its owning panel,
//! receives assignments, reports usage, and applies data-plane state.

pub mod check;
pub mod collectors;
pub mod config;
pub mod data_plane;
pub mod executor;
pub mod hysteria2_auth;
pub mod hysteria2_stats;
pub mod init;
pub mod kernel;
pub mod l2tp_cli;
mod log_spool;
pub mod meter;
pub mod metrics;
pub mod observations;
pub mod openvpn_auth;
pub mod openvpn_management;
pub mod planner;
pub mod process;
pub mod proxy;
pub mod replica;
pub mod runtime;
pub mod session_store;
pub mod shadowsocks_stats;
pub mod shaper;
pub mod snapshot;
pub mod state;
pub mod strongswan;
pub mod trojan_stats;
pub mod updater;
pub mod wireguard_apply;
pub mod xray_stats;

pub use config::{Config, NodeInstance};
pub use init::{InitOptions, InitReport, init};
pub use runtime::run;
