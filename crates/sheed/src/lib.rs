//! Directory-scoped sheed instances.
//!
//! The binary (`sheed`) is a thin CLI over this library. A **shared
//! installation** holds binaries and versioned resources; every **instance**
//! is an independent directory with its own `sheed.toml`, database URL,
//! secrets, certificates, and runtime paths.

pub mod config;
pub mod init;
pub mod reverse;
pub mod serve;
pub mod service;

pub use config::{Config, Instance};
pub use init::{InitOptions, InitReport, init};
pub use serve::{ServeOptions, serve};
pub use service::{systemd_unit, write_unit};
