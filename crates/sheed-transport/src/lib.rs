//! mTLS transport for the sheed node control plane.
//!
//! The master terminates TLS (nginx/haproxy passes the stream through). Both
//! sides present certificates signed by the node CA; the master additionally
//! checks the per-node bearer token against Postgres. The TLS leaf certificate
//! fingerprint is passed to the service and bound to the node record.
//!
//! Certificate provisioning helpers live in [`certs`].

use std::io::Cursor;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::{
    TlsConnector, client::TlsStream as ClientTlsStream, server::TlsStream as ServerTlsStream,
};

pub mod certs;

pub use rustls::ServerConfig;
pub use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("rustls error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("verifier error: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
    #[error("certificate generation error: {0}")]
    Certificate(String),
    #[error("no certificates in PEM input")]
    MissingCertificate,
    #[error("no private key in PEM input")]
    MissingKey,
    #[error("peer did not present a certificate")]
    MissingPeerCertificate,
    #[error("invalid server name: {0}")]
    InvalidServerName(String),
}

/// SHA-256 fingerprint used for node certificate pinning.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 fingerprint of the first certificate in a PEM bundle.
pub fn certificate_fingerprint_pem(pem: &str) -> Result<[u8; 32], TransportError> {
    let certs = parse_certs(pem)?;
    let first = certs.first().ok_or(TransportError::MissingCertificate)?;
    Ok(sha256(first.as_ref()))
}

fn install_provider() {
    // Safe to call more than once; ignore the "already installed" result.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let mut cursor = Cursor::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut cursor).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TransportError::MissingCertificate);
    }
    Ok(certs)
}

fn parse_key(pem: &str) -> Result<PrivateKeyDer<'static>, TransportError> {
    let mut cursor = Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut cursor)?.ok_or(TransportError::MissingKey)
}

/// Server config requiring a client certificate signed by `client_ca_pem`.
pub fn server_config(
    server_cert_pem: &str,
    server_key_pem: &str,
    client_ca_pem: &str,
) -> Result<Arc<ServerConfig>, TransportError> {
    install_provider();
    let certs = parse_certs(server_cert_pem)?;
    let key = parse_key(server_key_pem)?;
    let mut roots = RootCertStore::empty();
    for cert in parse_certs(client_ca_pem)? {
        roots.add(cert)?;
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Server config without client-certificate verification.
pub fn server_config_no_client(
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<Arc<ServerConfig>, TransportError> {
    install_provider();
    let certs = parse_certs(server_cert_pem)?;
    let key = parse_key(server_key_pem)?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Client config presenting `client_cert_pem`/`client_key_pem` and trusting
/// the CA in `ca_pem`.
pub fn client_config(
    client_cert_pem: &str,
    client_key_pem: &str,
    ca_pem: &str,
) -> Result<Arc<ClientConfig>, TransportError> {
    install_provider();
    let certs = parse_certs(client_cert_pem)?;
    let key = parse_key(client_key_pem)?;
    let mut roots = RootCertStore::empty();
    for cert in parse_certs(ca_pem)? {
        roots.add(cert)?;
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    Ok(Arc::new(config))
}

/// Accept a TCP stream as TLS and return the peer leaf certificate fingerprint.
pub async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
) -> Result<(ServerTlsStream<TcpStream>, [u8; 32]), TransportError> {
    let stream = acceptor.accept(stream).await?;
    let fingerprint = {
        let certificate = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or(TransportError::MissingPeerCertificate)?;
        sha256(certificate.as_ref())
    };
    Ok((stream, fingerprint))
}

/// Connect a TCP stream as TLS.
pub async fn connect_tls(
    addr: impl tokio::net::ToSocketAddrs,
    server_name: &str,
    config: Arc<ClientConfig>,
) -> Result<ClientTlsStream<TcpStream>, TransportError> {
    let stream = TcpStream::connect(addr).await?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| TransportError::InvalidServerName(server_name.to_owned()))?;
    Ok(TlsConnector::from(config).connect(name, stream).await?)
}

/// Marker used by callers that accept any `AsyncRead + AsyncWrite` stream.
pub trait TransportStream: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> TransportStream for T {}

#[cfg(test)]
mod tls_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn server_without_client_auth_roundtrips() {
        let ca = certs::GeneratedCa::generate().unwrap();
        let server = ca.issue_server(&["node.example"]).unwrap();
        let client = ca.issue_client("01TEST").unwrap();
        let server_config = server_config_no_client(&server.cert_pem, &server.key_pem).unwrap();
        let client_config = client_config(&client.cert_pem, &client.key_pem, &ca.cert_pem).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut buffer = [0u8; 4];
            stream.read_exact(&mut buffer).await.unwrap();
            stream.write_all(&buffer).await.unwrap();
        });
        let mut stream = connect_tls(address, "node.example", client_config)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buffer = [0u8; 4];
        stream.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"ping");
        task.await.unwrap();
    }
}
