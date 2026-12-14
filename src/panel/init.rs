//! First-run scaffolding for an instance directory.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rand::RngCore;

use crate::panel::config::{Config, Instance, write_private};

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub name: Option<String>,
    pub database_url: Option<String>,
    pub generate_certs: bool,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct InitReport {
    pub root: PathBuf,
    pub config_path: PathBuf,
    pub key_path: PathBuf,
    pub token_path: PathBuf,
    pub database_url: String,
    pub instance_id: Option<crate::id::Id>,
    pub created_config: bool,
    pub created_key: bool,
    pub generated_certs: bool,
}

pub fn init(mut instance: Instance, options: InitOptions) -> Result<InitReport> {
    let config_existed = instance.config_path.exists();
    if config_existed && !options.force {
        // Re-running init is allowed only to fill in missing pieces; refuse
        // changes that could silently rewrite an existing deployment.
        if options.name.is_some() || options.database_url.is_some() {
            anyhow::bail!(
                "{} already exists; pass --force to update name/database",
                instance.config_path.display()
            );
        }
    }

    if !config_existed {
        instance.config = Config::default();
        if let Some(name) = options.name.as_deref() {
            instance.config.instance.name = name.to_owned();
        } else {
            instance.config.instance.name = default_name(&instance.root);
        }
    } else if let Some(name) = options.name {
        instance.config.instance.name = name;
    }
    if instance.config.instance.id.is_none() {
        instance.config.instance.id = Some(crate::id::new());
    }

    if let Some(url) = options.database_url.clone() {
        instance.config.database.url = Some(url);
    } else if instance.config.database.url.is_none() {
        instance.config.database.url = Some(format!(
            "postgres://sheed@127.0.0.1:5432/{}",
            instance.config.instance.name
        ));
    }

    instance.ensure_layout()?;

    let created_config = !config_existed || options.force;
    let created_key = ensure_master_key(&instance.key_path(), options.force)?;
    let generated_certs = if options.generate_certs {
        ensure_certs(&mut instance, options.force)?
    } else {
        false
    };

    if created_config || generated_certs || !config_existed {
        instance.write_config()?;
    }

    let database_url = instance.database_url()?;
    Ok(InitReport {
        root: instance.root.clone(),
        config_path: instance.config_path.clone(),
        key_path: instance.key_path(),
        token_path: instance.token_path(),
        database_url,
        instance_id: instance.config.instance.id,
        created_config,
        created_key,
        generated_certs,
    })
}

fn default_name(root: &Path) -> String {
    root.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("sheed")
        .to_owned()
}

fn ensure_master_key(path: &Path, _force: bool) -> Result<bool> {
    if path.exists() {
        // Never rotate the voucher key implicitly: doing so would invalidate
        // every outstanding voucher. Rotation needs an explicit operator step.
        return Ok(false);
    }
    let mut bytes = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut text = hex::encode(bytes);
    text.push('\n');
    write_private(path, text.as_bytes())?;
    Ok(true)
}

/// Generate a local CA plus master server certificate. The CA private key is
/// written next to the certificates so a development instance is usable; for
/// production, keep `ca.key` offline and issue certificates separately.
fn ensure_certs(instance: &mut Instance, force: bool) -> Result<bool> {
    let certs = instance.certs_dir();
    let ca_cert = certs.join("ca.crt");
    let ca_key = certs.join("ca.key");
    let server_cert = certs.join("master.crt");
    let server_key = certs.join("master.key");

    if !force && ca_cert.exists() && ca_key.exists() && server_cert.exists() && server_key.exists()
    {
        return Ok(false);
    }

    let ca = crate::transport::certs::GeneratedCa::generate().context("generating local CA")?;
    let server = ca
        .issue_server(&["localhost", "127.0.0.1", &instance.config.instance.name])
        .context("issuing master certificate")?;

    write_private(&ca_key, ca.key_pem.as_bytes())?;
    std::fs::write(&ca_cert, ca.cert_pem.as_bytes())
        .with_context(|| format!("writing {}", ca_cert.display()))?;
    write_private(&server_key, server.key_pem.as_bytes())?;
    std::fs::write(&server_cert, server.cert_pem.as_bytes())
        .with_context(|| format!("writing {}", server_cert.display()))?;

    let certs_rel = instance.config.paths.certs.clone();
    instance.config.control.tls_cert = Some(format!("{certs_rel}/master.crt"));
    instance.config.control.tls_key = Some(format!("{certs_rel}/master.key"));
    instance.config.control.client_ca = Some(format!("{certs_rel}/ca.crt"));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_instance(name: &str) -> Instance {
        let root =
            std::env::temp_dir().join(format!("sheed-init-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        Instance {
            root: root.clone(),
            config_path: root.join("sheed.toml"),
            config: Config::default(),
        }
    }

    #[test]
    fn init_creates_layout_key_and_config() {
        let instance = temp_instance("layout");
        let root = instance.root.clone();
        let report = init(
            instance,
            InitOptions {
                name: Some("one".into()),
                database_url: Some("postgres://localhost/one".into()),
                generate_certs: false,
                force: false,
            },
        )
        .unwrap();
        assert!(report.created_config);
        assert!(report.created_key);
        assert!(root.join("sheed.toml").exists());
        assert!(root.join("data").is_dir());
        assert!(root.join("secrets/master.key").exists());
        let text = std::fs::read_to_string(root.join("sheed.toml")).unwrap();
        assert!(text.contains("name = \"one\""));
        assert!(text.contains("postgres://localhost/one"));
        let saved = Config::load(&root.join("sheed.toml")).unwrap();
        assert_eq!(saved.instance.name, "one");
        assert!(saved.instance.id.is_some());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn init_is_idempotent_and_keeps_the_key() {
        let instance = temp_instance("idempotent");
        let root = instance.root.clone();
        let first = init(
            instance.clone(),
            InitOptions {
                name: None,
                database_url: None,
                generate_certs: false,
                force: false,
            },
        )
        .unwrap();
        let key = std::fs::read_to_string(first.key_path.clone()).unwrap();
        let second = init(
            Instance::discover(Some(root.clone()), None).unwrap(),
            InitOptions {
                name: None,
                database_url: None,
                generate_certs: false,
                force: false,
            },
        )
        .unwrap();
        assert!(!second.created_key);
        assert_eq!(std::fs::read_to_string(second.key_path).unwrap(), key);
        let _ = std::fs::remove_dir_all(&root);
    }
}
