//! Structured logging setup.
//!
//! `SHEED_LOG_FORMAT=json` switches to JSON Lines for log shippers.
//! `RUST_LOG` controls verbosity, defaulting to info for sheed crates.

pub fn init() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "sheed_master=info,sheed=info,sheed_node=info,warn".into());
    let json = std::env::var("SHEED_LOG_FORMAT")
        .map(|value| value.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    }
}
