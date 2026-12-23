//! Shared path, config-file, and secret-file helpers for panel and node instances.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Resolve an instance root and configuration path.
///
/// `directory` or `home_env` selects the root; `config_path` overrides the
/// configuration file, with its parent used as the root when no directory was
/// supplied.
pub fn discover(
    directory: Option<PathBuf>,
    config_path: Option<PathBuf>,
    default_file: &str,
    home_env: &str,
) -> Result<(PathBuf, PathBuf)> {
    let (root, config_path) = match (directory, config_path) {
        (Some(directory), Some(config)) => (directory, config),
        (Some(directory), None) => (directory.clone(), directory.join(default_file)),
        (None, Some(config)) => {
            let root = config
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            (root, config)
        }
        (None, None) => {
            let root = std::env::var_os(home_env)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let config = root.join(default_file);
            (root, config)
        }
    };
    Ok((absolute(&root)?, absolute(&config_path)?))
}

/// Load a TOML configuration file with consistent path context.
pub fn load_toml<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
}

/// Serialize a configuration as pretty TOML.
pub fn to_toml<T: Serialize>(value: &T, label: &str) -> Result<String> {
    toml::to_string_pretty(value).with_context(|| format!("serializing {label}"))
}

/// Create every directory in `directories` if missing.
pub fn ensure_dirs(directories: &[PathBuf]) -> Result<()> {
    for directory in directories {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("creating {}", directory.display()))?;
    }
    Ok(())
}

/// Write a text file, creating its parent directory first.
pub fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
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
    write_private_inner(path, bytes, false)
}

/// Write `bytes` followed by a newline to `path` with mode `0600` on Unix.
pub fn write_private_line(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private_inner(path, bytes, true)
}

fn write_private_inner(path: &Path, bytes: &[u8], trailing_newline: bool) -> Result<()> {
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
        if trailing_newline {
            file.write_all(b"\n")?;
        }
        file.sync_all()
            .with_context(|| format!("syncing {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut data = bytes.to_vec();
        if trailing_newline {
            data.push(b'\n');
        }
        std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))?;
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
    fn relative_paths_resolve_against_the_root() {
        let root = Path::new("/srv/sheed/one");
        assert_eq!(resolve(root, "data"), PathBuf::from("/srv/sheed/one/data"));
        assert_eq!(
            resolve(root, "/var/lib/sheed"),
            PathBuf::from("/var/lib/sheed")
        );
    }

    #[test]
    fn discovery_and_text_files_create_layout() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("instance");
        let config_path = root.join("custom.toml");
        let (discovered_root, discovered_config) = discover(
            None,
            Some(config_path.clone()),
            "default.toml",
            "SHEED_TEST_UNUSED_HOME",
        )
        .unwrap();
        assert_eq!(discovered_root, absolute(&root).unwrap());
        assert_eq!(discovered_config, absolute(&config_path).unwrap());

        let nested = discovered_root.join("a/b/config.toml");
        write_text(&nested, "x = 1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&nested).unwrap(), "x = 1\n");

        let deep = discovered_root.join("state/deep");
        ensure_dirs(std::slice::from_ref(&deep)).unwrap();
        assert!(deep.is_dir());
    }

    #[test]
    fn private_files_are_restricted_and_secrets_are_trimmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        write_private_line(&path, b"token-value").unwrap();
        assert_eq!(read_secret(&path).unwrap().as_deref(), Some("token-value"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(read_secret(&dir.path().join("missing")).unwrap(), None);
    }
}
