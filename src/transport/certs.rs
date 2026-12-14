//! Certificate provisioning helpers.
//!
//! The CA private key should be kept offline. The master needs only the CA
//! certificate to verify node clients; it does not need the CA key at runtime.

use std::fmt;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

use crate::transport::TransportError;

pub struct GeneratedCa {
    pub cert_pem: String,
    pub key_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl fmt::Debug for GeneratedCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeneratedCa(<redacted key>)")
    }
}

pub struct GeneratedCert {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub key_pem: String,
    pub fingerprint: [u8; 32],
}

impl fmt::Debug for GeneratedCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GeneratedCert(<redacted key>)")
    }
}

impl GeneratedCa {
    /// Load an existing CA certificate and private key from PEM.
    ///
    /// The CA key should normally stay offline; this is used by the operator's
    /// certificate-issuing step, not by the running master.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, TransportError> {
        let key = KeyPair::from_pem(key_pem).map_err(cert_error)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(cert_error)?;
        Ok(Self {
            cert_pem: cert_pem.to_owned(),
            key_pem: key_pem.to_owned(),
            issuer,
        })
    }

    pub fn generate() -> Result<Self, TransportError> {
        Self::generate_named("sheed node CA")
    }

    /// Generate a CA with an explicit common name, for a separate trust domain
    /// such as OpenVPN clients.
    pub fn generate_named(common_name: &str) -> Result<Self, TransportError> {
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(cert_error)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);

        let key = KeyPair::generate().map_err(cert_error)?;
        let key_pem = key.serialize_pem();
        let cert = params.self_signed(&key).map_err(cert_error)?;
        let cert_pem = cert.pem();
        let issuer = Issuer::new(params, key);
        Ok(Self {
            cert_pem,
            key_pem,
            issuer,
        })
    }

    /// Issue a certificate with an explicit common name.
    ///
    /// Used for OpenVPN, where the common name is the identity clients see and
    /// `remote-cert-tls` checks the extended key usage.
    pub fn issue_named(
        &self,
        common_name: &str,
        server: bool,
    ) -> Result<GeneratedCert, TransportError> {
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(cert_error)?;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.extended_key_usages.push(if server {
            ExtendedKeyUsagePurpose::ServerAuth
        } else {
            ExtendedKeyUsagePurpose::ClientAuth
        });
        // OpenVPN's `remote-cert-tls` rejects certificates without a keyUsage
        // extension, even when extendedKeyUsage is present.
        params.key_usages = if server {
            vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ]
        } else {
            vec![KeyUsagePurpose::DigitalSignature]
        };
        self.issue(params)
    }

    pub fn issue_server(&self, names: &[&str]) -> Result<GeneratedCert, TransportError> {
        let san = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let mut params = CertificateParams::new(san).map_err(cert_error)?;
        params.distinguished_name.push(
            DnType::CommonName,
            names.first().copied().unwrap_or("sheed-master"),
        );
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        self.issue(params)
    }

    pub fn issue_client(
        &self,
        node_id: impl core::fmt::Display,
    ) -> Result<GeneratedCert, TransportError> {
        self.issue_node(node_id, &[])
    }

    /// Issue a node certificate that can act as both a control-protocol client
    /// and a reverse-control TLS server.
    ///
    /// The certificate always carries `sheed-node-<id>` as its common name and
    /// first SAN. Additional names (for example the node's public DNS name)
    /// are appended so a panel can verify the node when it dials it over the
    /// internet.
    pub fn issue_node(
        &self,
        node_id: impl core::fmt::Display,
        extra_names: &[&str],
    ) -> Result<GeneratedCert, TransportError> {
        let name = format!("sheed-node-{node_id}");
        let mut san = vec![name.clone()];
        for extra in extra_names {
            let extra = extra.trim();
            if !extra.is_empty() && !san.iter().any(|existing| existing == extra) {
                san.push(extra.to_owned());
            }
        }
        let mut params = CertificateParams::new(san).map_err(cert_error)?;
        params.distinguished_name.push(DnType::CommonName, name);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        self.issue(params)
    }

    fn issue(&self, params: CertificateParams) -> Result<GeneratedCert, TransportError> {
        let key = KeyPair::generate().map_err(cert_error)?;
        let key_pem = key.serialize_pem();
        let cert = params.signed_by(&key, &self.issuer).map_err(cert_error)?;
        let cert_der = cert.der().to_vec();
        let fingerprint = crate::transport::sha256(&cert_der);
        Ok(GeneratedCert {
            cert_pem: cert.pem(),
            cert_der,
            key_pem,
            fingerprint,
        })
    }
}

fn cert_error(error: rcgen::Error) -> TransportError {
    TransportError::Certificate(error.to_string())
}

#[cfg(test)]
mod named_tests {
    use super::*;

    #[test]
    fn issues_certificates_with_an_explicit_common_name() {
        let ca = GeneratedCa::generate_named("sheed OpenVPN CA").unwrap();
        let server = ca.issue_named("openvpn-server", true).unwrap();
        let client = ca.issue_named("user-42", false).unwrap();
        assert!(server.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(client.key_pem.contains("PRIVATE KEY"));
        assert_ne!(server.fingerprint, client.fingerprint);
        let reopened = GeneratedCa::from_pem(&ca.cert_pem, &ca.key_pem).unwrap();
        let again = reopened.issue_named("user-43", false).unwrap();
        assert!(again.cert_pem.contains("BEGIN CERTIFICATE"));
    }
}
