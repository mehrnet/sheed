//! Service-unit rendering.
//!
//! `sheed-panel service unit` produces a systemd unit for one instance without
//! touching `/etc`, so an operator can review it before installing it.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::panel::config::Instance;

pub fn systemd_unit(instance: &Instance, executable: &Path, user: Option<&str>) -> String {
    let root = instance.root.display();
    let exe = executable.display();
    let stop = instance
        .config
        .master
        .drain_timeout_seconds
        .saturating_add(15);
    let user_line = user
        .map(|user| format!("User={user}\n"))
        .unwrap_or_default();
    format!(
        "[Unit]\n\
         Description=sheed instance {name}\n\
         After=network-online.target postgresql.service\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={root}\n\
         ExecStart={exe} -C {root} serve\n\
         {user_line}Restart=on-failure\n\
         RestartSec=2\n\
         KillSignal=SIGTERM\n\
         TimeoutStopSec={stop}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        name = instance.config.instance.name,
    )
}

pub fn write_unit(
    instance: &Instance,
    executable: &Path,
    user: Option<&str>,
    output: Option<&Path>,
) -> Result<PathBuf> {
    let unit = systemd_unit(instance, executable, user);
    let path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| instance.services_dir().join("sheed-panel.service"));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(&path, unit).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::config::{Config, Instance};
    use std::path::PathBuf;

    #[test]
    fn unit_contains_instance_and_exec_paths() {
        let instance = Instance {
            root: PathBuf::from("/opt/sheed1"),
            config_path: PathBuf::from("/opt/sheed1/sheed.toml"),
            config: Config::default(),
        };
        let unit = systemd_unit(
            &instance,
            Path::new("/opt/sheed/current/bin/sheed-panel"),
            None,
        );
        assert!(unit.contains("WorkingDirectory=/opt/sheed1"));
        assert!(unit.contains("ExecStart=/opt/sheed/current/bin/sheed-panel -C /opt/sheed1 serve"));
        assert!(unit.contains("Restart=on-failure"));
        let unit = systemd_unit(
            &instance,
            Path::new("/bin/sheed-panel"),
            Some("sheed-panel"),
        );
        assert!(unit.contains("User=sheed-panel"));
    }
}
