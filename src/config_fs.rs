//! Shared path and secret-file helpers for panel and node instances.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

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
