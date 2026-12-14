use sheed::transport::certs::GeneratedCa;
use sheed::transport::{accept_tls, client_config, connect_tls, server_config, sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn mtls_roundtrip_and_fingerprint() {
    let ca = GeneratedCa::generate().unwrap();
    let server = ca.issue_server(&["localhost"]).unwrap();
    let client = ca.issue_client(7).unwrap();
    assert_eq!(client.fingerprint, sha256(&client.cert_der));

    let server_config = server_config(&server.cert_pem, &server.key_pem, &ca.cert_pem).unwrap();
    let client_config = client_config(&client.cert_pem, &client.key_pem, &ca.cert_pem).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);
    let expected_fingerprint = client.fingerprint;

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let (mut stream, fingerprint) = accept_tls(&acceptor, tcp).await.unwrap();
        assert_eq!(fingerprint, expected_fingerprint);
        let mut request = [0u8; 5];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"hello");
        stream.write_all(b"world").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let mut client_stream = connect_tls(addr, "localhost", client_config).await.unwrap();
    client_stream.write_all(b"hello").await.unwrap();
    let mut response = [0u8; 5];
    client_stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"world");
    server_task.await.unwrap();
}

#[tokio::test]
async fn a_client_from_another_ca_is_rejected() {
    let server_ca = GeneratedCa::generate().unwrap();
    let other_ca = GeneratedCa::generate().unwrap();
    let server = server_ca.issue_server(&["localhost"]).unwrap();
    let rogue_client = other_ca.issue_client(9).unwrap();

    let server_config =
        server_config(&server.cert_pem, &server.key_pem, &server_ca.cert_pem).unwrap();
    let client_config = client_config(
        &rogue_client.cert_pem,
        &rogue_client.key_pem,
        &server_ca.cert_pem,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(accept_tls(&acceptor, tcp).await.is_err());
    });

    let result = async {
        let mut stream = connect_tls(addr, "localhost", client_config).await?;
        stream.write_all(b"x").await?;
        let mut response = [0u8; 1];
        stream.read_exact(&mut response).await?;
        Ok::<_, sheed::transport::TransportError>(())
    }
    .await;
    assert!(result.is_err());
    let _ = server_task.await;
}

#[test]
fn generated_certificates_have_expected_fingerprints() {
    let ca = GeneratedCa::generate().unwrap();
    let server = ca.issue_server(&["localhost"]).unwrap();
    assert_eq!(server.fingerprint, sha256(&server.cert_der));
    assert_ne!(server.fingerprint, ca.issue_client(1).unwrap().fingerprint);
}

#[test]
fn pem_fingerprint_matches_the_der_digest() {
    let ca = sheed::transport::certs::GeneratedCa::generate().unwrap();
    let client = ca.issue_client(7).unwrap();
    let from_pem = sheed::transport::certificate_fingerprint_pem(&client.cert_pem).unwrap();
    assert_eq!(from_pem, client.fingerprint);
}
