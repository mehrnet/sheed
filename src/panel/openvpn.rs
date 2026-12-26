//! Panel-owned OpenVPN certificate authority.
//!
//! The panel is the source of truth: it creates the CA once per instance,
//! issues the server certificate for each inbound, and issues one client
//! certificate per subscription. Every issuance is attributed to the
//! action that triggered it in the journal.

use std::fs;
use std::path::Path;

use crate::config_fs::write_private;
use crate::transport::certs::{GeneratedCa, GeneratedCert};
use anyhow::{Context, Result};
use serde_json::Value;

/// How OpenVPN clients authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// Username/password only.
    UserPass,
    /// Client certificate only.
    Cert,
    /// Client certificate and username/password.
    Both,
    /// No client authentication.
    None,
}

impl AuthMode {
    /// Read `auth_mode`, falling back to `client_cert` for older inbounds.
    pub fn from_settings(settings: &Value) -> Self {
        match settings.get("auth_mode").and_then(Value::as_str) {
            Some("user_pass") => Self::UserPass,
            Some("cert") => Self::Cert,
            Some("both") => Self::Both,
            Some("none") => Self::None,
            _ => {
                if settings
                    .get("client_cert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    Self::Both
                } else {
                    Self::UserPass
                }
            }
        }
    }

    pub fn needs_user_pass(self) -> bool {
        matches!(self, Self::UserPass | Self::Both)
    }

    pub fn needs_client_cert(self) -> bool {
        matches!(self, Self::Cert | Self::Both)
    }
}

/// Generate an OpenVPN `tls-crypt` static key (2048 bits).
///
/// The key is shared by the server and every client of the inbound and hides
/// the control channel from protocol fingerprinting.
pub fn generate_tls_crypt_key() -> String {
    use rand::RngCore;
    let mut key = [0u8; 256];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut out = String::from(
        "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n",
    );
    for line in key.chunks(16) {
        for byte in line {
            out.push_str(&format!("{byte:02x}"));
        }
        out.push('\n');
    }
    out.push_str("-----END OpenVPN Static key V1-----\n");
    out
}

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

/// Whether the inbound's CA is the panel-owned CA (or absent, in which case
/// the panel owns and creates the trust domain).
pub fn ca_is_panel_owned(certs_dir: &Path, settings: &Value) -> bool {
    let Some(ca_pem) = settings
        .get("ca_pem")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return true;
    };
    let Ok(panel_ca) = fs::read_to_string(certs_dir.join("openvpn-ca.crt")) else {
        return false;
    };
    panel_ca.trim() == ca_pem
}

fn decode_pem_der(pem: &str, marker: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let begin = format!("-----BEGIN {marker}-----");
    let end = format!("-----END {marker}-----");
    let body = pem.split(&begin).nth(1)?.split(&end).next()?;
    base64::engine::general_purpose::STANDARD
        .decode(body.split_whitespace().collect::<String>())
        .ok()
}

/// Common Name from a PEM X.509 certificate, when it parses.
pub fn certificate_common_name(pem: &str) -> Option<String> {
    let der = decode_pem_der(pem, "CERTIFICATE")?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .map(str::to_owned)
}

/// Whether a server certificate's issuer matches the configured CA subject.
/// Returns `None` when either PEM cannot be parsed (legacy test material).
pub fn certificate_matches_ca(cert_pem: &str, ca_pem: &str) -> Option<bool> {
    let cert_der = decode_pem_der(cert_pem, "CERTIFICATE")?;
    let ca_der = decode_pem_der(ca_pem, "CERTIFICATE")?;
    let (_, cert) = x509_parser::parse_x509_certificate(&cert_der).ok()?;
    let (_, ca) = x509_parser::parse_x509_certificate(&ca_der).ok()?;
    Some(
        cert.issuer().as_raw() == ca.subject().as_raw()
            && cert.verify_signature(Some(ca.public_key())).is_ok(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_the_ca_and_issues_certificates() {
        let dir = std::env::temp_dir().join(format!("sheed-openvpn-ca-{}", crate::id::new()));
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

    #[test]
    fn auth_mode_reads_settings_and_falls_back_to_client_cert() {
        use serde_json::json;
        assert_eq!(
            AuthMode::from_settings(&json!({ "auth_mode": "user_pass" })),
            AuthMode::UserPass
        );
        assert_eq!(
            AuthMode::from_settings(&json!({ "auth_mode": "cert" })),
            AuthMode::Cert
        );
        assert_eq!(
            AuthMode::from_settings(&json!({ "auth_mode": "both" })),
            AuthMode::Both
        );
        assert_eq!(
            AuthMode::from_settings(&json!({ "auth_mode": "none" })),
            AuthMode::None
        );
        assert_eq!(
            AuthMode::from_settings(&json!({ "client_cert": true })),
            AuthMode::Both
        );
        assert_eq!(AuthMode::from_settings(&json!({})), AuthMode::UserPass);
        assert!(AuthMode::Both.needs_user_pass());
        assert!(AuthMode::Both.needs_client_cert());
        assert!(AuthMode::Cert.needs_client_cert());
        assert!(!AuthMode::Cert.needs_user_pass());
        assert!(!AuthMode::None.needs_user_pass());
        assert!(!AuthMode::None.needs_client_cert());
    }

    #[test]
    fn distinguishes_panel_owned_and_custom_cas() {
        use serde_json::json;

        let dir = tempfile::tempdir().unwrap();
        let certs = dir.path();
        let ca = OpenVpnCa::load_or_generate(certs).unwrap();
        let server = ca.issue_server("vpn.example.test").unwrap();

        assert!(ca_is_panel_owned(certs, &json!({})));
        assert!(ca_is_panel_owned(
            certs,
            &json!({ "ca_pem": ca.cert_pem() })
        ));
        assert!(!ca_is_panel_owned(
            certs,
            &json!({ "ca_pem": "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----" })
        ));
        assert_eq!(
            certificate_common_name(&server.cert_pem).as_deref(),
            Some("vpn.example.test")
        );
        assert_eq!(
            certificate_matches_ca(&server.cert_pem, ca.cert_pem()),
            Some(true)
        );

        let other = OpenVpnCa::load_or_generate(&dir.path().join("other")).unwrap();
        let other_server = other.issue_server("other.example.test").unwrap();
        assert_eq!(
            certificate_matches_ca(&server.cert_pem, other.cert_pem()),
            Some(false)
        );
        assert_eq!(
            certificate_matches_ca(&other_server.cert_pem, other.cert_pem()),
            Some(true)
        );
        assert_eq!(
            certificate_matches_ca("not a certificate", ca.cert_pem()),
            None
        );
    }

    #[test]
    fn generates_a_valid_tls_crypt_key() {
        let key = generate_tls_crypt_key();
        assert!(key.starts_with("#\n# 2048 bit OpenVPN static key\n#\n"));
        assert!(key.contains("-----BEGIN OpenVPN Static key V1-----"));
        assert!(key.contains("-----END OpenVPN Static key V1-----"));
        let lines = key
            .lines()
            .filter(|line| line.len() == 32 && line.chars().all(|ch| ch.is_ascii_hexdigit()))
            .count();
        assert_eq!(lines, 16);
    }
}
