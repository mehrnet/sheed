//! Instance configuration and path resolution.
//!
//! A sheed **installation** is shared and versioned (for example
//! `/opt/sheed/versions/0.1.0`). An **instance** is a directory with its own
//! `sheed.toml`, database URL, certificates, and runtime paths. Relative paths
//! in the configuration always resolve against the instance root, so several
//! instances can share one binary installation without sharing state.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CONFIG_FILE: &str = "sheed.toml";
pub const DEFAULT_API_LISTEN: &str = "127.0.0.1:54330";
pub const DEFAULT_CONTROL_LISTEN: &str = "127.0.0.1:54331";
pub const DEFAULT_KEY_FILE: &str = "secrets/master.key";
pub const DEFAULT_DRAIN_TIMEOUT_SECONDS: u64 = 30;

/// Top-level `sheed.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub instance: InstanceSection,
    pub api: ApiSection,
    pub control: ControlSection,
    pub database: DatabaseSection,
    pub master: MasterSection,
    pub paths: PathsSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InstanceSection {
    pub name: String,
}

impl Default for InstanceSection {
    fn default() -> Self {
        Self {
            name: "sheed".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiSection {
    /// Local HTTP listen address.
    pub listen: String,
    /// URL the CLI should use for this instance, for example behind a proxy.
    pub public_url: Option<String>,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            listen: DEFAULT_API_LISTEN.to_owned(),
            public_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlSection {
    /// Local node-control listen address.
    pub listen: String,
    /// PEM server certificate for mTLS control.
    pub tls_cert: Option<String>,
    /// PEM server private key for mTLS control.
    pub tls_key: Option<String>,
    /// PEM CA used to verify node client certificates.
    pub client_ca: Option<String>,
    /// Reject nodes unless their certificate and token match the store.
    pub require_node_auth: bool,
}

impl Default for ControlSection {
    fn default() -> Self {
        Self {
            listen: DEFAULT_CONTROL_LISTEN.to_owned(),
            tls_cert: None,
            tls_key: None,
            client_ca: None,
            require_node_auth: true,
        }
    }
}

impl ControlSection {
    /// True when all three mTLS paths are configured.
    pub fn has_tls(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some() && self.client_ca.is_some()
    }

    /// True when exactly one or two mTLS paths are configured.
    pub fn is_partial_tls(&self) -> bool {
        let set = [
            self.tls_cert.is_some(),
            self.tls_key.is_some(),
            self.client_ca.is_some(),
        ]
        .into_iter()
        .filter(|value| *value)
        .count();
        set != 0 && set != 3
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseSection {
    /// Postgres URL. Mutually exclusive with `url_env`.
    pub url: Option<String>,
    /// Environment variable holding the Postgres URL.
    pub url_env: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MasterSection {
    /// Voucher master key file (128 hex characters).
    pub key_file: String,
    /// Maximum drain grace period on shutdown.
    pub drain_timeout_seconds: u64,
}

impl Default for MasterSection {
    fn default() -> Self {
        Self {
            key_file: DEFAULT_KEY_FILE.to_owned(),
            drain_timeout_seconds: DEFAULT_DRAIN_TIMEOUT_SECONDS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsSection {
    pub data: String,
    pub run: String,
    pub logs: String,
    pub certs: String,
    pub secrets: String,
    pub services: String,
}

impl Default for PathsSection {
    fn default() -> Self {
        Self {
            data: "data".to_owned(),
            run: "run".to_owned(),
            logs: "logs".to_owned(),
            certs: "certs".to_owned(),
            secrets: "secrets".to_owned(),
            services: "services".to_owned(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("serializing configuration")
    }
}

/// A loaded instance: its root directory, config file, and parsed config.
#[derive(Debug, Clone)]
pub struct Instance {
    pub root: PathBuf,
    pub config_path: PathBuf,
    pub config: Config,
}

impl Instance {
    /// Resolve the instance root and config path.
    ///
    /// * `--directory` (or `SHEED_HOME`) sets the root.
    /// * `--config` sets the file. Without `--directory`, the file's parent is
    ///   the root.
    /// * With neither, the root is `SHEED_HOME` or the current directory.
    pub fn discover(directory: Option<PathBuf>, config_path: Option<PathBuf>) -> Result<Self> {
        let (root, config_path) = match (directory, config_path) {
            (Some(directory), Some(config)) => (directory, config),
            (Some(directory), None) => (directory.clone(), directory.join(DEFAULT_CONFIG_FILE)),
            (None, Some(config)) => {
                let root = config
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                (root, config)
            }
            (None, None) => {
                let root = std::env::var_os("SHEED_HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let config = root.join(DEFAULT_CONFIG_FILE);
                (root, config)
            }
        };

        let root = absolute(&root)?;
        let config_path = absolute(&config_path)?;
        let config = if config_path.exists() {
            Config::load(&config_path)?
        } else {
            Config::default()
        };
        Ok(Self {
            root,
            config_path,
            config,
        })
    }

    /// Fail unless the instance has a configuration file.
    pub fn require_config(self) -> Result<Self> {
        if !self.config_path.exists() {
            bail!(
                "no instance configuration at {}; run `sheed -C {} init`",
                self.config_path.display(),
                self.root.display()
            );
        }
        Ok(self)
    }

    /// Resolve a configured path against the instance root. `~/` expands to
    /// the current user's home directory; absolute paths are unchanged.
    pub fn path(&self, value: &str) -> PathBuf {
        resolve(&self.root, value)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.path(&self.config.paths.data)
    }

    pub fn run_dir(&self) -> PathBuf {
        self.path(&self.config.paths.run)
    }

    pub fn log_dir(&self) -> PathBuf {
        self.path(&self.config.paths.logs)
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.path(&self.config.paths.certs)
    }

    pub fn secrets_dir(&self) -> PathBuf {
        self.path(&self.config.paths.secrets)
    }

    pub fn services_dir(&self) -> PathBuf {
        self.path(&self.config.paths.services)
    }

    /// Cached CLI bearer token for this instance.
    pub fn token_path(&self) -> PathBuf {
        self.secrets_dir().join("api.token")
    }

    pub fn key_path(&self) -> PathBuf {
        self.path(&self.config.master.key_file)
    }

    pub fn tls_paths(&self) -> Option<(PathBuf, PathBuf, PathBuf)> {
        if !self.config.control.has_tls() {
            return None;
        }
        Some((
            self.path(self.config.control.tls_cert.as_deref()?),
            self.path(self.config.control.tls_key.as_deref()?),
            self.path(self.config.control.client_ca.as_deref()?),
        ))
    }

    /// Resolve the Postgres URL from config or the environment.
    pub fn database_url(&self) -> Result<String> {
        if let Some(url) = self.config.database.url.as_deref()
            && !url.trim().is_empty()
        {
            return Ok(url.to_owned());
        }
        if let Some(name) = self.config.database.url_env.as_deref() {
            return std::env::var(name)
                .with_context(|| format!("environment variable {name} is not set"));
        }
        if let Ok(url) = std::env::var("SHEED_DATABASE_URL") {
            return Ok(url);
        }
        bail!(
            "database URL is not configured; set database.url in {} or SHEED_DATABASE_URL",
            self.config_path.display()
        )
    }

    /// URL the CLI uses for this instance.
    pub fn api_url(&self) -> String {
        if let Some(url) = self.config.api.public_url.as_deref()
            && !url.trim().is_empty()
        {
            return url.trim_end_matches('/').to_owned();
        }
        let listen = self.config.api.listen.trim();
        let listen = listen
            .replace("0.0.0.0", "127.0.0.1")
            .replace("[::]", "[::1]");
        format!("http://{listen}")
    }

    pub fn ensure_layout(&self) -> Result<()> {
        for directory in [
            self.data_dir(),
            self.run_dir(),
            self.log_dir(),
            self.certs_dir(),
            self.secrets_dir(),
            self.services_dir(),
        ] {
            std::fs::create_dir_all(&directory)
                .with_context(|| format!("creating {}", directory.display()))?;
        }
        Ok(())
    }

    pub fn write_config(&self) -> Result<()> {
        if let Some(parent) = self.config_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let text = self.config.to_toml()?;
        std::fs::write(&self.config_path, text)
            .with_context(|| format!("writing {}", self.config_path.display()))
    }
}

/// Resolve `value` against `root`, expanding a leading `~/`.
pub fn resolve(root: &Path, value: &str) -> PathBuf {
    if let Some(rest) = value.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

/// Absolute path without requiring the target to exist.
pub fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).with_context(|| format!("resolving {}", path.display()))
}

/// Write `bytes` to `path` with mode `0600` on Unix.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("writing {}", path.display()))?;
        file.write_all(bytes)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Read a secret file, trimming trailing whitespace.
pub fn read_secret(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(value) => Ok(Some(value.trim().to_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_resolve_against_the_instance_root() {
        let root = Path::new("/srv/sheed/one");
        assert_eq!(resolve(root, "data"), PathBuf::from("/srv/sheed/one/data"));
        assert_eq!(
            resolve(root, "/var/lib/sheed"),
            PathBuf::from("/var/lib/sheed")
        );
    }

    #[test]
    fn partial_tls_is_detected() {
        let mut control = ControlSection::default();
        assert!(!control.has_tls());
        assert!(!control.is_partial_tls());
        control.tls_cert = Some("cert.pem".into());
        assert!(!control.has_tls());
        assert!(control.is_partial_tls());
        control.tls_key = Some("key.pem".into());
        control.client_ca = Some("ca.pem".into());
        assert!(control.has_tls());
        assert!(!control.is_partial_tls());
    }

    #[test]
    fn config_roundtrips() {
        let mut config = Config::default();
        config.instance.name = "one".into();
        config.database.url = Some("postgres://localhost/one".into());
        let text = config.to_toml().unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.instance.name, "one");
        assert_eq!(
            parsed.database.url.as_deref(),
            Some("postgres://localhost/one")
        );
    }

    #[test]
    fn api_url_replaces_wildcard_hosts() {
        let mut instance = Instance {
            root: PathBuf::from("/tmp/sheed"),
            config_path: PathBuf::from("/tmp/sheed/sheed.toml"),
            config: Config::default(),
        };
        assert_eq!(instance.api_url(), "http://127.0.0.1:54330");
        instance.config.api.listen = "0.0.0.0:9000".into();
        assert_eq!(instance.api_url(), "http://127.0.0.1:9000");
        instance.config.api.public_url = Some("https://panel.example.com/".into());
        assert_eq!(instance.api_url(), "https://panel.example.com");
    }
}
