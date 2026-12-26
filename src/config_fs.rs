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
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            anyhow::bail!(
                "refusing to write private file through symlink {}",
                path.display()
            );
        }
        if metadata.is_dir() {
            anyhow::bail!("private file path is a directory: {}", path.display());
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::sync::atomic::{AtomicU64, Ordering};
        static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let file_name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("private file path has no file name"))?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".{}.{}.{}.tmp",
            file_name.to_string_lossy(),
            std::process::id(),
            sequence
        ));
        let result = (|| -> Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .with_context(|| format!("writing {}", tmp.display()))?;
            file.write_all(bytes)?;
            if trailing_newline {
                file.write_all(b"\n")?;
            }
            file.sync_all()
                .with_context(|| format!("syncing {}", tmp.display()))?;
            drop(file);
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("restricting {}", tmp.display()))?;
            std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
            if let Ok(directory) = std::fs::File::open(parent) {
                let _ = directory.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
    #[cfg(not(unix))]
    {
        let mut data = bytes.to_vec();
        if trailing_newline {
            data.push(b'\n');
        }
        std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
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

    #[cfg(unix)]
    #[test]
    fn private_writes_replace_atomically_and_refuse_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        write_private_line(&path, b"first").unwrap();
        write_private_line(&path, b"second").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "second
"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep").unwrap();
        let link = dir.path().join("linked-token");
        symlink(&outside, &link).unwrap();
        let error = write_private_line(&link, b"attacked").unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error:#}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}
