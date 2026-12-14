//! First-run scaffolding for a node directory.

use std::path::Path;

use anyhow::{Context, Result};
use rand::RngCore;

use crate::node::config::{self, Config, NodeInstance};

#[derive(Debug, Clone, Default)]
pub struct InitOptions {
    /// Panel-issued node id. When set, the node keeps this identity instead of
    /// generating a new one.
    pub id: Option<String>,
    pub name: Option<String>,
    pub control: Option<String>,
    pub server_name: Option<String>,
    pub token: Option<String>,
    pub token_file: Option<String>,
    pub ca: Option<std::path::PathBuf>,
    pub cert: Option<std::path::PathBuf>,
    pub key: Option<std::path::PathBuf>,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct InitReport {
    pub root: std::path::PathBuf,
    pub config_path: std::path::PathBuf,
    pub token_path: std::path::PathBuf,
    pub control: String,
    pub node_id: Option<crate::id::Id>,
    pub created_config: bool,
    pub generated_token: bool,
    pub copied_certs: bool,
    pub fingerprint: Option<String>,
}

pub fn init(mut instance: NodeInstance, options: InitOptions) -> Result<InitReport> {
    let config_existed = instance.config_path.exists();
    if config_existed && !options.force {
        let changing = options.id.is_some()
            || options.name.is_some()
            || options.control.is_some()
            || options.server_name.is_some();
        if changing {
            anyhow::bail!(
                "{} already exists; pass --force to change node identity or panel endpoint",
                instance.config_path.display()
            );
        }
    }

    if !config_existed {
        instance.config = Config::default();
    }

    if let Some(name) = options.name.clone() {
        instance.config.node.name = name;
    } else if !config_existed {
        instance.config.node.name = default_name(&instance.root);
    }
    if let Some(id) = options.id.as_deref() {
        let id = crate::id::parse(id)
            .context("node id must be a machine-appointed 26-character ULID")?;
        if instance.config.node.id.is_some_and(|current| current != id) && !options.force {
            anyhow::bail!("node id already set; pass --force to change it");
        }
        instance.config.node.id = Some(id);
    } else if instance.config.node.id.is_none() {
        instance.config.node.id = Some(crate::id::new());
    }
    if let Some(control) = options.control.clone() {
        instance.config.panel.control = control;
    }
    if let Some(server_name) = options.server_name.clone() {
        instance.config.panel.server_name = server_name;
    }
    if let Some(token_file) = options.token_file.clone() {
        instance.config.node.token_file = token_file;
    }

    instance.ensure_layout()?;

    let copied_certs = copy_certs(&mut instance, &options)?;
    let generated_token = ensure_token(&instance, options.token.as_deref())?;
    let fingerprint = config::certificate_fingerprint(&instance.cert_path())?;
    let created_config = !config_existed || options.force || copied_certs;

    if created_config {
        instance.write_config()?;
    }

    Ok(InitReport {
        root: instance.root.clone(),
        config_path: instance.config_path.clone(),
        token_path: instance.token_path(),
        control: instance.config.panel.control.clone(),
        node_id: instance.config.node.id,
        created_config,
        generated_token,
        copied_certs,
        fingerprint,
    })
}

fn default_name(root: &Path) -> String {
    root.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("node")
        .to_owned()
}

fn ensure_token(instance: &NodeInstance, token: Option<&str>) -> Result<bool> {
    let path = instance.token_path();
    if let Some(token) = token {
        instance.write_token(token)?;
        return Ok(false);
    }
    if path.exists() {
        return Ok(false);
    }
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = config::hex_encode(&bytes);
    instance.write_token(&token)?;
    println!("generated node token (shown once): {token}");
    println!("provision this token on the panel with `nodes.provision`");
    Ok(true)
}

fn copy_certs(instance: &mut NodeInstance, options: &InitOptions) -> Result<bool> {
    let mut copied = false;
    let certs = instance.certs_dir();
    if let Some(source) = &options.ca {
        let target = certs.join("ca.crt");
        copy_cert(source, &target)?;
        instance.config.panel.ca = relative_or_absolute(instance, &target);
        copied = true;
    }
    if let Some(source) = &options.cert {
        let target = certs.join("node.crt");
        copy_cert(source, &target)?;
        instance.config.panel.cert = relative_or_absolute(instance, &target);
        copied = true;
    }
    if let Some(source) = &options.key {
        let target = certs.join("node.key");
        copy_cert(source, &target)?;
        restrict(&target)?;
        instance.config.panel.key = relative_or_absolute(instance, &target);
        copied = true;
    }
    Ok(copied)
}

fn copy_cert(source: &Path, target: &Path) -> Result<()> {
    if source == target {
        return Ok(());
    }
    std::fs::copy(source, target).with_context(|| {
        format!(
            "copying certificate {} to {}",
            source.display(),
            target.display()
        )
    })?;
    Ok(())
}

fn restrict(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn relative_or_absolute(instance: &NodeInstance, path: &Path) -> String {
    path.strip_prefix(&instance.root)
        .map(|relative| relative.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::config::NodeInstance;

    fn temp_instance(name: &str) -> NodeInstance {
        let root = std::env::temp_dir().join(format!(
            "sheed-node-init-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        NodeInstance {
            root: root.clone(),
            config_path: root.join("sheed-node.toml"),
            config: Config::default(),
        }
    }

    #[test]
    fn init_creates_layout_config_and_token() {
        let instance = temp_instance("layout");
        let root = instance.root.clone();
        let report = init(
            instance,
            InitOptions {
                name: Some("node-1".into()),
                control: Some("tls://panel.example:54331".into()),
                ..InitOptions::default()
            },
        )
        .unwrap();
        assert!(report.created_config);
        assert!(report.generated_token);
        assert!(root.join("sheed-node.toml").is_file());
        assert!(root.join("secrets/node.token").is_file());
        assert!(root.join("state").is_dir());
        let saved = Config::load(&root.join("sheed-node.toml")).unwrap();
        assert!(saved.node.id.is_some());
        assert_eq!(saved.node.name, "node-1");
        assert_eq!(saved.panel.control, "tls://panel.example:54331");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn init_keeps_an_existing_token() {
        let instance = temp_instance("token");
        let root = instance.root.clone();
        let first = init(
            instance,
            InitOptions {
                token: Some("fixed-token".into()),
                ..InitOptions::default()
            },
        )
        .unwrap();
        assert!(!first.generated_token);
        assert_eq!(
            std::fs::read_to_string(root.join("secrets/node.token"))
                .unwrap()
                .trim(),
            "fixed-token"
        );
        let second = init(
            NodeInstance::discover(Some(root.clone()), None).unwrap(),
            InitOptions::default(),
        )
        .unwrap();
        assert!(!second.generated_token);
        let _ = std::fs::remove_dir_all(&root);
    }
}
