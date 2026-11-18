//! Panel-owned OpenVPN certificate authority.
//!
//! The panel is the source of truth: it creates the CA once per instance,
//! issues the server certificate for each inbound, and issues one client
//! certificate per subscription grant. Every issuance is attributed to the
//! action that triggered it in the journal.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sheed_transport::certs::{GeneratedCa, GeneratedCert};

pub struct OpenVpnCa {
    ca: GeneratedCa,
}

impl OpenVpnCa {
    /// Load the instance CA, creating it on first use.
    pub fn load_or_generate(certs_dir: &Path) -> Result<Self> {
        let cert_path = certs_dir.join("openvpn-ca.crt");
        let key_path = certs_dir.join("openvpn-ca.key");
        let ca = if cert_path.exists() && key_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("reading {}", cert_path.display()))?;
            let key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("reading {}", key_path.display()))?;
            GeneratedCa::from_pem(&cert_pem, &key_pem).context("loading the OpenVPN CA")?
        } else {
            fs::create_dir_all(certs_dir)
                .with_context(|| format!("creating {}", certs_dir.display()))?;
            let ca = GeneratedCa::generate_named("sheed OpenVPN CA")
                .context("generating the OpenVPN CA")?;
            fs::write(&cert_path, &ca.cert_pem)
                .with_context(|| format!("writing {}", cert_path.display()))?;
            write_private(&key_path, ca.key_pem.as_bytes())?;
            ca
        };
        Ok(Self { ca })
    }

    pub fn cert_pem(&self) -> &str {
        &self.ca.cert_pem
    }

    pub fn issue_server(&self, name: &str) -> Result<GeneratedCert> {
        self.ca
            .issue_named(name, true)
            .with_context(|| format!("issuing the OpenVPN server certificate for {name}"))
    }

    pub fn issue_client(&self, name: &str) -> Result<GeneratedCert> {
        self.ca
            .issue_named(name, false)
            .with_context(|| format!("issuing the OpenVPN client certificate for {name}"))
    }
}

fn write_private(path: &PathBuf, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_the_ca_and_issues_certificates() {
        let dir = std::env::temp_dir().join(format!("sheed-openvpn-ca-{}", sheed_id::new()));
        let first = OpenVpnCa::load_or_generate(&dir).unwrap();
        let server = first.issue_server("openvpn-inbound").unwrap();
        let client = first.issue_client("user-42").unwrap();
        assert!(server.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(client.key_pem.contains("PRIVATE KEY"));

        // Reloading keeps the same CA, so previously issued certs still verify.
        let second = OpenVpnCa::load_or_generate(&dir).unwrap();
        assert_eq!(first.cert_pem(), second.cert_pem());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
