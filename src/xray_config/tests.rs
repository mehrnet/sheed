use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[test]
fn derives_reality_public_key_like_xray() {
    assert_eq!(
        public_key("qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY").as_deref(),
        Some("xQbieZeOIaOKHWnxuYsv5bS4LpEplF-pa9CpmSqjhAo")
    );
}

#[test]
fn parses_tls_ws_settings_for_client_and_server() {
    let settings = json!({
        "port": 8443,
        "network": "ws",
        "security": "tls",
        "client_host": "vpn.example.test",
        "client_port": 443,
        "tls": {"server_name": "vpn.example.test", "alpn": ["h2", "http/1.1"]},
        "ws": {"host": "cdn.example.test", "path": "/stream"}
    });
    let parsed = parse_settings("vless", &settings).unwrap();
    assert_eq!(parsed.advertised_host(), Some("vpn.example.test"));
    assert_eq!(parsed.effective_sni(), Some("vpn.example.test"));
    let client = parsed.client_stream_settings().unwrap();
    assert_eq!(client["network"], "ws");
    assert_eq!(client["security"], "tls");
    assert_eq!(client["wsSettings"]["path"], "/stream");
    assert_eq!(client["wsSettings"]["host"], "cdn.example.test");
    assert_eq!(client["tlsSettings"]["serverName"], "vpn.example.test");
    let server = parsed
        .server_stream_settings(Some("/tmp/cert.pem"), Some("/tmp/key.pem"))
        .unwrap();
    assert_eq!(server["security"], "tls");
    assert_eq!(
        server["tlsSettings"]["certificates"][0]["certificateFile"],
        "/tmp/cert.pem"
    );
    let external = parsed.server_stream_settings(None, None).unwrap();
    assert_eq!(external["security"], "none");
}

#[test]
fn parses_reality_xhttp_and_grpc() {
    let key = "qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY";
    let settings = json!({
        "port": 443,
        "network": "xhttp",
        "security": "reality",
        "flow": "xtls-rprx-vision",
        "xhttp": {"host": "cdn.example.test", "path": "/x", "mode": "stream-up"},
        "reality": {
            "dest": "example.com:443",
            "server_names": ["example.com"],
            "private_key": key,
            "short_ids": ["0123456789abcdef"],
            "spider_x": "/"
        }
    });
    assert!(parse_settings("vless", &settings).is_err());
    let mut settings = settings;
    settings["network"] = json!("tcp");
    let parsed = parse_settings("vless", &settings).unwrap();
    let client = parsed.client_stream_settings().unwrap();
    assert_eq!(client["security"], "reality");
    assert_eq!(
        client["realitySettings"]["publicKey"],
        "xQbieZeOIaOKHWnxuYsv5bS4LpEplF-pa9CpmSqjhAo"
    );
    assert_eq!(client["realitySettings"]["serverName"], "example.com");
    let server = parsed.server_stream_settings(None, None).unwrap();
    assert_eq!(server["security"], "reality");
    assert_eq!(server["realitySettings"]["privateKey"], key);
    assert_eq!(parsed.flow.as_deref(), Some("xtls-rprx-vision"));

    let grpc = json!({
        "port": 443,
        "network": "grpc",
        "security": "tls",
        "grpc": {"service_name": "svc", "multi_mode": true}
    });
    let parsed = parse_settings("vmess", &grpc).unwrap();
    let client = parsed.client_stream_settings().unwrap();
    assert_eq!(client["grpcSettings"]["serviceName"], "svc");
    assert_eq!(client["grpcSettings"]["multiMode"], true);
}

#[test]
fn engine_override_normalizes_legacy_and_structured_settings() {
    let legacy_trojan = json!({
        "engine": "xray",
        "port": 8443,
        "transport": "websocket",
        "ws": {
            "host": "edge.example.test",
            "path": "/trojan",
            "client_port": 443,
            "tls": true
        }
    });
    assert!(uses_xray_engine("trojan", &legacy_trojan));
    assert!(!uses_xray_engine("trojan", &json!({"port": 8443})));
    let parsed = parse_settings("trojan", &legacy_trojan).unwrap();
    assert_eq!(parsed.network, XrayNetwork::Ws);
    assert_eq!(parsed.security, XraySecurity::Tls);
    assert_eq!(parsed.ws.path, "/trojan");
    assert_eq!(parsed.advertised_host(), Some("edge.example.test"));
    assert_eq!(parsed.client_port, Some(443));

    let legacy_ss = json!({
        "engine": "xray",
        "port": 8388,
        "method": "2022-blake3-aes-128-gcm",
        "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
        "transport": "websocket",
        "ws": {
            "host": "cdn.example.test",
            "path": "/ss",
            "client_port": 443,
            "tls": true
        }
    });
    let parsed_ss = parse_settings("shadowsocks", &legacy_ss).unwrap();
    assert_eq!(parsed_ss.network, XrayNetwork::Ws);
    assert_eq!(parsed_ss.security, XraySecurity::Tls);
    assert_eq!(
        parsed_ss.shadowsocks_method.as_deref(),
        Some("2022-blake3-aes-128-gcm")
    );

    let proxy = parse_settings(
        "socks",
        &json!({"engine": "xray", "port": 1080, "auth": "userpass", "udp": false}),
    )
    .unwrap();
    assert!(proxy.proxy_auth_userpass);
    assert!(!proxy.proxy_udp);
}

#[test]
fn builds_outbounds_for_existing_xray_protocols() {
    let trojan = parse_settings(
        "trojan",
        &json!({"engine": "xray", "port": 443, "network": "ws", "security": "tls"}),
    )
    .unwrap();
    let outbound = client_outbound(
        "trojan",
        &trojan,
        &json!({"username": "t1", "password": "secret"}),
        "edge.example.test",
        443,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbound["protocol"], "trojan");
    assert_eq!(outbound["settings"]["password"], "secret");
    assert_eq!(outbound["streamSettings"]["network"], "ws");

    let ss = parse_settings(
        "shadowsocks",
        &json!({
            "engine": "xray",
            "port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
        }),
    )
    .unwrap();
    let outbound = client_outbound(
        "shadowsocks",
        &ss,
        &json!({"username": "u1", "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="}),
        "ss.example.test",
        8388,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbound["protocol"], "shadowsocks");
    assert_eq!(outbound["settings"]["method"], "2022-blake3-aes-128-gcm");
    assert_eq!(
        outbound["settings"]["password"],
        "qQln3GlVCZi5iJUObJVNCw==:oE/s2z9Q8EWORAB8B3UCxw=="
    );

    let proxy = parse_settings(
        "socks",
        &json!({"engine": "xray", "port": 1080, "auth": "userpass"}),
    )
    .unwrap();
    let outbound = client_outbound(
        "socks",
        &proxy,
        &json!({"username": "u1", "password": "p1"}),
        "proxy.example.test",
        1080,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbound["protocol"], "socks");
    assert_eq!(outbound["settings"]["user"], "u1");
    assert_eq!(outbound["settings"]["pass"], "p1");
}

#[test]
fn rejects_invalid_xray_settings_and_credentials() {
    assert!(parse_settings("vless", &json!({"network": "tcp"})).is_err());
    assert!(
        parse_settings(
            "vless",
            &json!({"port": 443, "security": "reality", "reality": {}})
        )
        .is_err()
    );
    assert!(
        parse_settings(
            "vless",
            &json!({
                "port": 443,
                "network": "ws",
                "flow": "xtls-rprx-vision"
            })
        )
        .is_err()
    );
    assert!(parse_settings("wireguard", &json!({"port": 443})).is_err());
    assert!(valid_uuid("11111111-1111-4111-8111-111111111111"));
    assert!(!valid_uuid("not-a-uuid"));
    assert!(validate_user(&json!({"uuid": "11111111-1111-4111-8111-111111111111"})).is_ok());
    assert!(validate_user(&json!({})).is_err());
}

#[test]
fn builds_vless_and_vmess_outbounds() {
    let settings = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "tcp",
            "security": "tls",
            "tls": {
                "server_name": "vpn.example.test",
                "cert_pem": "CERT",
                "key_pem": "KEY"
            },
            "flow": "xtls-rprx-vision"
        }),
    )
    .unwrap();
    let outbound = client_outbound(
        "vless",
        &settings,
        &json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
        "vpn.example.test",
        443,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbound["protocol"], "vless");
    assert_eq!(outbound["settings"]["address"], "vpn.example.test");
    assert_eq!(outbound["settings"]["port"], 443);
    assert_eq!(outbound["settings"]["flow"], "xtls-rprx-vision");
    assert_eq!(outbound["streamSettings"]["security"], "tls");
}

#[test]
fn parses_advanced_tls_finalmask_mux_and_sockopt() {
    let settings = json!({
        "port": 443,
        "network": "ws",
        "security": "tls",
        "client_host": "edge.example.test",
        "client_port": 443,
        "tls": {
            "server_name": "edge.example.test",
            "alpn": "h2,http/1.1",
            "allowInsecure": true,
            "fingerprint": "unsafe",
            "pinned_peer_cert_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "verify_peer_cert_by_name": ["edge.example.test"],
            "cipher_suites": "TLS_AES_128_GCM_SHA256",
            "ech_config_list": "AEhYQw==",
            "ech_force_query": "full"
        },
        "ws": {
            "host": "cdn.example.test",
            "path": "/ws",
            "headers": {"X-Test": "1"},
            "heartbeat_period": 15
        },
        "finalmask": {
            "tcp": [{"type": "fragment", "settings": {
                "packets": "tlshello", "length": "100-200", "interval": "10-20", "max_split": "3-6"
            }}]
        },
        "mux": {"enabled": true, "concurrency": 8, "xudpConcurrency": 16, "xudpProxyUDP443": "reject"},
        "sockopt": {"mark": 7, "domainStrategy": "ForceIP"}
    });
    let parsed = parse_settings("vless", &settings).unwrap();
    let client = parsed.client_stream_settings().unwrap();
    assert_eq!(client["network"], "ws");
    assert_eq!(client["tlsSettings"]["alpn"][1], "http/1.1");
    assert_eq!(client["tlsSettings"]["allowInsecure"], true);
    assert_eq!(client["tlsSettings"]["fingerprint"], "unsafe");
    assert_eq!(
        client["tlsSettings"]["pinnedPeerCertSha256"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        client["tlsSettings"]["verifyPeerCertByName"],
        "edge.example.test"
    );
    assert_eq!(
        client["tlsSettings"]["cipherSuites"],
        "TLS_AES_128_GCM_SHA256"
    );
    assert_eq!(client["tlsSettings"]["echConfigList"], "AEhYQw==");
    assert_eq!(client["tlsSettings"]["echForceQuery"], "full");
    assert_eq!(client["wsSettings"]["heartbeatPeriod"], 15);
    assert_eq!(client["wsSettings"]["headers"]["X-Test"], "1");
    assert_eq!(
        client["finalmask"]["tcp"][0]["settings"]["length"],
        "100-200"
    );
    assert_eq!(client["finalmask"]["tcp"][0]["settings"]["maxSplit"], "3-6");
    assert_eq!(client["sockopt"]["mark"], 7);

    let server = parsed
        .server_stream_settings(Some("/tmp/cert.pem"), Some("/tmp/key.pem"))
        .unwrap();
    assert_eq!(server["security"], "tls");
    assert_eq!(
        server["tlsSettings"]["certificates"][0]["certificateFile"],
        "/tmp/cert.pem"
    );
    assert!(server["tlsSettings"].get("echConfigList").is_none());
    assert_eq!(
        server["finalmask"]["tcp"][0]["settings"]["lengths"][0],
        "100-200"
    );

    let outbound = client_outbound(
        "vless",
        &parsed,
        &json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
        "edge.example.test",
        443,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbound["mux"]["enabled"], true);
    assert_eq!(outbound["mux"]["xudpConcurrency"], 16);
    assert_eq!(outbound["mux"]["xudpProxyUDP443"], "reject");
}

#[test]
fn parses_reality_mldsa_and_vless_encryption() {
    let key = "qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY";
    let seed = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let verify = URL_SAFE_NO_PAD.encode([2u8; 1952]);
    let mut settings = json!({
        "port": 443,
        "network": "tcp",
        "security": "reality",
        "flow": "xtls-rprx-vision",
        "encryption": "mlkem768x25519plus.native.0rtt.test",
        "decryption": "mlkem768x25519plus.native.0rtt.server",
        "reality": {
            "dest": "example.com:443",
            "serverNames": ["example.com"],
            "privateKey": key,
            "shortIds": ["0123456789abcdef"],
            "spiderX": "/",
            "mldsa65Verify": verify
        }
    });
    assert!(parse_settings("vless", &settings).is_err());

    settings["reality"]["mldsa65Seed"] = json!(seed);
    let parsed = parse_settings("vless", &settings).unwrap();
    assert_eq!(parsed.encryption, "mlkem768x25519plus.native.0rtt.test");
    assert_eq!(parsed.decryption, "mlkem768x25519plus.native.0rtt.server");
    let client = parsed.client_stream_settings().unwrap();
    assert_eq!(client["realitySettings"]["mldsa65Verify"], verify);
    let server = parsed.server_stream_settings(None, None).unwrap();
    assert_eq!(server["realitySettings"]["mldsa65Seed"], seed);
    assert_eq!(server["realitySettings"]["mldsa65Verify"], verify);
    let outbound = client_outbound(
        "vless",
        &parsed,
        &json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
        "vpn.example.test",
        443,
        "proxy",
    )
    .unwrap();
    assert_eq!(
        outbound["settings"]["encryption"],
        "mlkem768x25519plus.native.0rtt.test"
    );

    let mut invalid = settings.clone();
    invalid["reality"]["mldsa65Seed"] = json!(URL_SAFE_NO_PAD.encode([1u8; 16]));
    assert!(parse_settings("vless", &invalid).is_err());
}

#[test]
fn parses_new_transports_and_xhttp_options() {
    let httpupgrade = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "httpupgrade",
            "security": "none",
            "httpupgrade": {"host": "up.example.test", "path": "/up", "headers": {"X-Test": "1"}}
        }),
    )
    .unwrap();
    let stream = httpupgrade.client_stream_settings().unwrap();
    assert_eq!(stream["network"], "httpupgrade");
    assert_eq!(stream["httpupgradeSettings"]["path"], "/up");
    assert_eq!(stream["httpupgradeSettings"]["host"], "up.example.test");

    let kcp = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "kcp",
            "kcp": {"mtu": 1400, "tti": 40, "uplinkCapacity": 7, "congestion": true, "headerType": "wechat"}
        }),
    )
    .unwrap();
    let stream = kcp.client_stream_settings().unwrap();
    assert_eq!(stream["kcpSettings"]["mtu"], 1400);
    assert_eq!(stream["kcpSettings"]["tti"], 40);
    assert_eq!(stream["kcpSettings"]["uplinkCapacity"], 7);
    assert_eq!(stream["kcpSettings"]["downlinkCapacity"], 20);
    assert_eq!(stream["kcpSettings"]["congestion"], true);
    assert_eq!(stream["kcpSettings"]["header"]["type"], "wechat");

    let quic = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "quic",
            "quic": {"security": "secret", "key": "/key", "header_type": "srtp"}
        }),
    )
    .unwrap();
    let stream = quic.client_stream_settings().unwrap();
    assert_eq!(stream["quicSettings"]["security"], "secret");
    assert_eq!(stream["quicSettings"]["key"], "/key");
    assert_eq!(stream["quicSettings"]["header"]["type"], "srtp");

    let h2 = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "h2",
            "h2": {"host": "h2.example.test", "path": "/h2", "headers": {"X-Test": "1"}}
        }),
    )
    .unwrap();
    let stream = h2.client_stream_settings().unwrap();
    assert_eq!(stream["network"], "h2");
    assert_eq!(stream["h2Settings"]["host"][0], "h2.example.test");
    assert_eq!(stream["h2Settings"]["path"], "/h2");
    assert_eq!(stream["h2Settings"]["headers"]["X-Test"][0], "1");

    let tcp = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "tcp",
            "tcp": {"header_type": "http"}
        }),
    )
    .unwrap();
    let stream = tcp.client_stream_settings().unwrap();
    assert_eq!(stream["tcpSettings"]["header"]["type"], "http");
    assert_eq!(stream["tcpSettings"]["header"]["request"]["method"], "GET");

    let grpc = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "grpc",
            "grpc": {
                "service_name": "svc",
                "multi_mode": true,
                "idle_timeout": 30,
                "permit_without_stream": true,
                "user_agent": "custom-agent"
            }
        }),
    )
    .unwrap();
    let stream = grpc.client_stream_settings().unwrap();
    assert_eq!(stream["grpcSettings"]["idle_timeout"], 30);
    assert_eq!(stream["grpcSettings"]["health_check_timeout"], 20);
    assert_eq!(stream["grpcSettings"]["initial_windows_size"], 35538);
    assert_eq!(stream["grpcSettings"]["permit_without_stream"], true);
    assert_eq!(stream["grpcSettings"]["user_agent"], "custom-agent");

    let xdrive = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "xdrive",
            "xdrive": {
                "remote_folder": "/x",
                "service": "s3",
                "secrets": ["token"],
                "segment_bytes": 1048576,
                "xmux": {"max_concurrency": "4-8", "hKeepAlivePeriod": 0}
            }
        }),
    )
    .unwrap();
    let stream = xdrive.client_stream_settings().unwrap();
    assert_eq!(stream["xdriveSettings"]["remoteFolder"], "/x");
    assert_eq!(stream["xdriveSettings"]["segmentBytes"], 1048576);
    assert_eq!(stream["xdriveSettings"]["xmux"]["maxConcurrency"], "4-8");
    let outbound = client_outbound(
        "vless",
        &xdrive,
        &json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
        "vpn.example.test",
        443,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbound["mux"]["enabled"], true);
    assert!(!link_representable(
        "vless",
        &json!({"port": 443, "network": "xdrive", "xdrive": {"service": "s3"}})
    ));

    let xhttp = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "xhttp",
            "security": "tls",
            "xhttp": {
                "host": "cdn.example.test",
                "path": "/x",
                "mode": "packet-up",
                "sc_max_each_post_bytes": "100-200",
                "xPaddingBytes": 256,
                "no_grpc_header": false,
                "headers": {"X-Test": "1"},
                "xmux": {"max_concurrency": "4-8", "hKeepAlivePeriod": 0},
                "download_settings": {
                    "address": "download.example.test",
                    "port": 443,
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {"serverName": "download.example.test"},
                    "wsSettings": {"path": "/dl", "host": "cdn.example.test"}
                }
            }
        }),
    )
    .unwrap();
    let stream = xhttp.client_stream_settings().unwrap();
    let extra = &stream["xhttpSettings"]["extra"];
    assert_eq!(extra["scMaxEachPostBytes"], "100-200");
    assert_eq!(extra["xPaddingBytes"], "256");
    assert_eq!(extra["headers"]["X-Test"], "1");
    assert_eq!(extra["xmux"]["maxConcurrency"], "4-8");
    assert_eq!(extra["xmux"]["hKeepAlivePeriod"], 0);
    assert_eq!(
        extra["downloadSettings"]["address"],
        "download.example.test"
    );
    assert_eq!(extra["downloadSettings"]["network"], "ws");
    assert_eq!(
        extra["downloadSettings"]["tlsSettings"]["serverName"],
        "download.example.test"
    );
    assert_eq!(extra["downloadSettings"]["wsSettings"]["path"], "/dl");
}

#[test]
fn builds_legacy_fragment_and_noise_dialer_outbounds() {
    let settings = parse_settings(
        "vless",
        &json!({
            "port": 443,
            "network": "tcp",
            "security": "tls",
            "tls": {
                "server_name": "edge.example.test",
                "cert_pem": "-----BEGIN CERTIFICATE-----\nQ0E=\n-----END CERTIFICATE-----",
                "key_pem": "-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----"
            },
            "fragment_settings": {"xray": {
                "packets": "tlshello", "length": "100-200", "interval": "10-20", "maxSplit": "3-6"
            }},
            "noise_settings": {"xray": [{
                "type": "rand", "packet": "10-20", "delay": "1-2", "apply_to": "ipv4"
            }]}
        }),
    )
    .unwrap();
    let outbounds = client_outbounds(
        "vless",
        &settings,
        &json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
        "edge.example.test",
        443,
        "proxy",
    )
    .unwrap();
    assert_eq!(outbounds.len(), 2);
    assert_eq!(
        outbounds[0]["streamSettings"]["sockopt"]["dialerProxy"],
        "dialer"
    );
    assert_eq!(outbounds[1]["tag"], "dialer");
    assert_eq!(outbounds[1]["protocol"], "freedom");
    assert_eq!(outbounds[1]["settings"]["fragment"]["interval"], "10-20");
    assert_eq!(outbounds[1]["settings"]["noises"][0]["applyTo"], "ipv4");
    assert_eq!(
        settings.legacy_fragment_link().as_deref(),
        Some("100-200,10-20,tlshello")
    );
}
