use super::*;
use crate::store::InboundUserRecord;
use serde_json::json;

fn inbound(protocol: &str) -> InboundRecord {
    InboundRecord {
        id: "inbound-1".into(),
        name: "Germany".into(),
        protocol: protocol.into(),
        settings: json!({
            "interface": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "address": "10.66.0.1/24",
                "listen_port": 51820,
                "mtu": 1380
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "private_key": "client+private/key=",
                "allowed_ips": "10.66.0.2/32",
                "preshared_key": "psk+value=",
                "persistent_keepalive": 25
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn wireguard_link_carries_every_client_field() {
    let record = inbound("wireguard");
    let server_public = crate::panel::provision::wireguard_public_key(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    )
    .unwrap();
    let link = wireguard_link(&record, 7, "wg.example.test", "Germany").unwrap();
    assert!(link.starts_with("wireguard://client%2Bprivate%2Fkey%3D@wg.example.test:51820?"));
    assert!(link.contains(&format!("publickey={}", percent_encode(&server_public))));
    assert!(link.contains("address=10.66.0.2%2F32"));
    assert!(link.contains("mtu=1380"));
    assert!(link.contains("presharedkey=psk%2Bvalue%3D"));
    assert!(link.contains("keepalive=25"));
    assert!(link.ends_with("#Germany"));
}

#[test]
fn wireguard_group_link_uses_the_group_port_and_subnet() {
    let record = inbound("wireguard");
    let link = wireguard_link_with_group(
        &record,
        7,
        "wg.example.test",
        "Germany",
        Some(GroupEndpoint {
            port: 51821,
            address: Some("10.66.1.1/24"),
        }),
    )
    .unwrap();
    assert!(link.contains("@wg.example.test:51821?"), "{link}");
    assert!(link.contains("address=10.66.1.2%2F32"), "{link}");
    assert_eq!(
        remap_allowed_ips("10.66.0.9/32", "10.66.0.1/24", "10.66.4.1/24"),
        "10.66.4.9/32"
    );
}

#[test]
fn wireguard_link_brackets_ipv6_hosts() {
    let record = inbound("wireguard");
    let link = wireguard_link(&record, 7, "2001:db8::1", "v6").unwrap();
    assert!(link.contains("@[2001:db8::1]:51820?"));
}

#[test]
fn links_reject_host_delimiters() {
    let record = inbound("wireguard");
    for host in [
        "evil.example/path",
        "user@evil.example",
        "evil.example?x=1",
        "evil.example#fragment",
        "evil.example bad",
    ] {
        assert!(
            wireguard_link(&record, 7, host, "x").is_none(),
            "{host} should be rejected"
        );
    }
}

#[test]
fn wireguard_link_requires_an_enabled_matching_user() {
    let mut record = inbound("wireguard");
    assert!(wireguard_link(&record, 99, "host", "x").is_none());
    record.users[0].enabled = false;
    assert!(wireguard_link(&record, 7, "host", "x").is_none());
}

#[test]
fn amneziawg_link_carries_hiddify_parameters() {
    let mut record = inbound("amneziawg");
    record.settings["interface"]["jc"] = json!(4);
    record.settings["interface"]["jmin"] = json!(40);
    record.settings["interface"]["jmax"] = json!(70);
    record.settings["interface"]["s1"] = json!(15);
    record.settings["interface"]["s2"] = json!(20);
    record.settings["interface"]["h1"] = json!("100-200");
    record.settings["interface"]["h2"] = json!(300);
    record.settings["interface"]["h3"] = json!(400);
    record.settings["interface"]["h4"] = json!(500);
    let link = wireguard_link(&record, 7, "awg.example.test", "Germany").unwrap();
    assert!(link.starts_with("awg://client%2Bprivate%2Fkey%3D@awg.example.test:51820?"));
    assert!(link.contains("&jc=4&jmin=40&jmax=70&s1=15&s2=20"));
    assert!(link.contains("&h1=100-200&h2=300&h3=400&h4=500"));
    assert!(link.contains("address=10.66.0.2%2F32"));
    assert!(link.ends_with("#Germany"));
}

#[test]
fn wireguard_link_ignores_non_tunnel_protocols() {
    assert!(wireguard_link(&inbound("openvpn"), 7, "host", "x").is_none());
}

#[test]
fn openvpn_uri_embeds_the_complete_profile() {
    let profile = "client\ndev tun\nremote vpn.test 1194\n<ca>\nCA\n</ca>\n";
    let link = openvpn_uri(profile, "Germany", Some("user@example"), Some("p+a ss"));
    let payload = link
        .strip_prefix("ovpn://")
        .unwrap()
        .split(['?', '#'])
        .next()
        .unwrap();
    let decoded = String::from_utf8(BASE64.decode(payload).unwrap()).unwrap();
    assert_eq!(decoded, profile.trim());
    assert!(link.contains("?user=user%40example&pass=p%2Ba%20ss#Germany"));
}

#[test]
fn wireguard_link_rejects_missing_host() {
    assert!(wireguard_link(&inbound("wireguard"), 7, "   ", "x").is_none());
}

#[test]
fn shadowsocks_link_carries_method_identity_and_user_key() {
    let record = InboundRecord {
        id: "ss-1".into(),
        name: "SS Germany".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-128-gcm",
            "port": 8388,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = shadowsocks_link(&record, 7, "ss.example.test", "SS Germany").unwrap();
    assert_eq!(
        link,
        "ss://2022-blake3-aes-128-gcm:qQln3GlVCZi5iJUObJVNCw%3D%3D:oE%2Fs2z9Q8EWORAB8B3UCxw%3D%3D@ss.example.test:8388#SS%20Germany"
    );
    let group_link = shadowsocks_link_with_group(
        &record,
        7,
        "ss.example.test",
        "SS Germany",
        Some(GroupEndpoint {
            port: 8390,
            address: None,
        }),
    )
    .unwrap();
    assert!(
        group_link.contains("@ss.example.test:8390#"),
        "{group_link}"
    );
}

#[test]
fn shadowsocks_v2rayng_outbound_uses_xray_ws_tls_settings() {
    let record = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "test.m2x.ir",
                "path": "/api/v1/stream",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let outbound = shadowsocks_v2rayng_outbound(&record, 7, "SS WS").unwrap();
    assert_eq!(outbound["protocol"], "shadowsocks");
    assert_eq!(outbound["tag"], "SS WS");
    assert_eq!(outbound["settings"]["address"], "test.m2x.ir");
    assert_eq!(outbound["settings"]["port"], 443);
    assert_eq!(
        outbound["settings"]["password"],
        "qQln3GlVCZi5iJUObJVNCw==:oE/s2z9Q8EWORAB8B3UCxw=="
    );
    assert_eq!(outbound["streamSettings"]["network"], "ws");
    assert_eq!(outbound["streamSettings"]["security"], "tls");
    assert_eq!(
        outbound["streamSettings"]["wsSettings"]["path"],
        "/api/v1/stream"
    );
    assert_eq!(
        outbound["streamSettings"]["tlsSettings"]["serverName"],
        "test.m2x.ir"
    );
}

#[test]
fn shadowsocks_v2rayng_config_wraps_the_outbound_for_older_clients() {
    let record = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "test.m2x.ir",
                "path": "/api/v1/stream",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let config = shadowsocks_v2rayng_config(&record, 7, "SS WS").unwrap();
    assert_eq!(config["remarks"], "SS WS");
    assert_eq!(config["outbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(config["outbounds"][0]["tag"], "proxy");
    assert_eq!(config["outbounds"][0]["streamSettings"]["security"], "tls");
    assert!(
        config["outbounds"][0]["streamSettings"]["tlsSettings"]
            .get("allowInsecure")
            .is_none()
    );
    let inbounds = config["inbounds"].as_array().unwrap();
    assert!(
        inbounds
            .iter()
            .any(|inbound| { inbound["protocol"] == "socks" && inbound["port"] == 10808 })
    );
    assert!(
        inbounds
            .iter()
            .any(|inbound| { inbound["protocol"] == "http" && inbound["port"] == 10809 })
    );
    assert_eq!(config["outbounds"][0]["mux"]["enabled"], false);
    assert_eq!(config["dns"]["queryStrategy"], "UseIPv4");
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|rule| rule["port"] == "53"));
    assert!(rules.iter().all(|rule| {
        let text = rule.to_string();
        !text.contains("geosite:ir") && !text.contains("geoip:ir") && !text.contains("domain:ir")
    }));
    assert!(rules.iter().any(|rule| {
        rule["domain"]
            .as_array()
            .is_some_and(|domains| domains.iter().any(|domain| domain == "regexp:\\.ir$"))
    }));
    assert!(rules.iter().all(|rule| {
        let text = rule.to_string();
        !text.contains("geosite:") && !text.contains("geoip:")
    }));
    assert!(rules.iter().any(|rule| {
        rule["ip"]
            .as_array()
            .is_some_and(|ips| ips.iter().any(|ip| ip == "192.168.0.0/16"))
    }));
}

#[test]
fn shadowsocks_websocket_link_adds_v2ray_plugin_options() {
    let record = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "test.m2x.ir",
                "path": "/api/v1/stream",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = shadowsocks_link(&record, 7, "origin.example.test", "SS WS").unwrap();
    assert!(link.contains("@test.m2x.ir:443?"), "{link}");
    assert!(
        link.contains(
            "plugin=v2ray-plugin%3Btls%3Bhost%3Dtest.m2x.ir%3Bpath%3D%2Fapi%2Fv1%2Fstream"
        ),
        "{link}"
    );
    assert!(link.ends_with("#SS%20WS"), "{link}");
}

#[test]
fn shadowsocks_websocket_group_keeps_the_public_client_port() {
    let record = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "test.m2x.ir",
                "path": "/api/v1/stream",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = shadowsocks_link_with_group(
        &record,
        7,
        "origin.example.test",
        "SS WS",
        Some(GroupEndpoint {
            port: 8389,
            address: None,
        }),
    )
    .unwrap();
    assert!(link.contains("@edge.example.test:443?"), "{link}");
    assert!(!link.contains("8389"), "{link}");
}

#[test]
fn shadowsocks_websocket_link_can_use_a_client_host_override() {
    let mut record = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "test.m2x.ir",
                "path": "/api/v1/stream",
                "client_host": "185.143.233.64",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = shadowsocks_link(&record, 7, "origin.example.test", "SS WS").unwrap();
    assert!(link.contains("@185.143.233.64:443?"), "{link}");
    record.settings["ws"]["tls"] = json!(false);
    record.settings["ws"]["client_port"] = json!(8088);
    let link = shadowsocks_link(&record, 7, "origin.example.test", "SS WS").unwrap();
    assert!(link.contains("@185.143.233.64:8088?"), "{link}");
    assert!(link.contains("plugin=v2ray-plugin%3Bhost%3D"), "{link}");
    assert!(link.contains("%3Bmux%3D0"), "{link}");
}

#[test]
fn shadowsocks_link_requires_an_enabled_matching_user() {
    let mut record = InboundRecord {
        id: "ss-1".into(),
        name: "SS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-128-gcm",
            "port": 8388,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw=="
        }),
        enabled: true,
        generation: 1,
        nodes: vec![],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    assert!(shadowsocks_link(&record, 99, "host", "x").is_none());
    record.users[0].enabled = false;
    assert!(shadowsocks_link(&record, 7, "host", "x").is_none());
}

#[test]
fn hysteria2_link_carries_userpass_and_sni() {
    let record = InboundRecord {
        id: "hy2-1".into(),
        name: "HY2".into(),
        protocol: "hysteria2".into(),
        settings: json!({
            "port": 443,
            "sni": "hy.example.test",
            "obfs": "salamander",
            "obfs_password": "obfs-pass"
        }),
        enabled: true,
        generation: 1,
        nodes: vec![],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({ "username": "u1", "password": "p1" }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = hysteria2_link(&record, 7, "hy.example.test", "HY2").unwrap();
    assert!(
        link.starts_with("hysteria2://u1:p1@hy.example.test:443/?"),
        "{link}"
    );
    assert!(link.contains("sni=hy.example.test"), "{link}");
    assert!(link.contains("security=tls"), "{link}");
    assert!(link.contains("obfs=salamander"), "{link}");
    assert!(link.contains("obfs-password=obfs-pass"), "{link}");
    assert!(link.ends_with("#HY2"), "{link}");
}

#[test]
fn proxy_links_use_the_group_port_and_optional_auth() {
    let mut record = InboundRecord {
        id: "proxy-1".into(),
        name: "Proxy".into(),
        protocol: "mixed".into(),
        settings: json!({ "port": 1080, "auth": "none" }),
        enabled: true,
        generation: 1,
        nodes: vec![],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({ "username": "alice", "password": "secret" }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let group = GroupEndpoint {
        port: 2080,
        address: None,
    };
    assert_eq!(
        socks_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
        Some("socks5://host.example:2080#Proxy")
    );
    assert_eq!(
        http_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
        Some("http://host.example:2080#Proxy")
    );

    record.settings = json!({ "port": 1080, "auth": "userpass" });
    assert_eq!(
        socks_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
        Some("socks5://alice:secret@host.example:2080#Proxy")
    );
    assert_eq!(
        http_link_with_group(&record, 7, "host.example", "Proxy", Some(group)).as_deref(),
        Some("http://alice:secret@host.example:2080#Proxy")
    );
    assert!(socks_link_with_group(&record, 8, "host.example", "Proxy", Some(group)).is_none());
}

#[test]
fn hysteria2_link_pins_the_server_certificate() {
    let record = InboundRecord {
        id: "hy2-pin".into(),
        name: "HY2 PIN".into(),
        protocol: "hysteria2".into(),
        settings: json!({
            "port": 9443,
            "cert_pem": "-----BEGIN CERTIFICATE-----\nMIIBezCCASGgAwIBAgIUMxXKpacp3UOLaFfRwL3iehJvUUgwCgYIKoZIzj0EAwIw\nEzERMA8GA1UEAwwIcGluLXRlc3QwHhcNMjYxMTI2MjA1MjQ0WhcNMjYxMTI4MjA1\nMjQ0WjATMREwDwYDVQQDDAhwaW4tdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABP1IcMTOSpG38MrOYGquSxJXHV5oxSZGf+5BQ7/7Rzbkw2LshKfZDwvSrej3\n1vygAUBkqYSYepuh4k0jltg3MDujUzBRMB0GA1UdDgQWBBTsQUrlUSpLvkBBZD9K\n2BHk8yFO5jAfBgNVHSMEGDAWgBTsQUrlUSpLvkBBZD9K2BHk8yFO5jAPBgNVHRMB\nAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIAfnAiRzzlY9p0kosjsokejQL+V5\nVJrPvcszu4CudHqkAiEAi5L6jozhLZMtsYJWV8tOCFcrNqBWBbRZmB2KXLmDVSE=\n-----END CERTIFICATE-----\n",
            "key_pem": "KEY",
            "insecure": true
        }),
        enabled: true,
        generation: 1,
        nodes: vec![],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({ "username": "u1", "password": "p1" }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = hysteria2_link(&record, 7, "host.example", "HY2").unwrap();
    assert!(
        link.contains("pinSHA256=7f0b3fd7479ae04bd252588f8bb46e5f8d225880aae296b74f2e225f59005ed5"),
        "{link}"
    );
    assert!(link.contains("insecure=1"), "{link}");
    assert!(link.contains("security=tls"), "{link}");
}

#[test]
fn subscription_encodes_links_one_per_line() {
    let links = vec!["wireguard://a".to_owned(), "wireguard://b".to_owned()];
    let encoded = encode_subscription(&links);
    let decoded = BASE64.decode(encoded).unwrap();
    assert_eq!(
        String::from_utf8(decoded).unwrap(),
        "wireguard://a\nwireguard://b"
    );
}

#[test]
fn trojan_websocket_link_uses_the_cdn_host_and_path() {
    let record = InboundRecord {
        id: "trojan-ws".into(),
        name: "Trojan WS".into(),
        protocol: "trojan".into(),
        settings: json!({
            "port": 8443,
            "transport": "websocket",
            "ws": {
                "host": "trojan.example.test",
                "path": "/cdn/trojan",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({"username": "t7", "password": "p@ss word"}),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let link = trojan_link_with_group(&record, 7, "origin.example.test", "Trojan", None).unwrap();
    assert!(
        link.starts_with("trojan://p%40ss%20word@edge.example.test:443?"),
        "{link}"
    );
    assert!(link.contains("type=ws"), "{link}");
    assert!(link.contains("security=tls"), "{link}");
    assert!(link.contains("host=trojan.example.test"), "{link}");
    assert!(link.contains("path=%2Fcdn%2Ftrojan"), "{link}");
    assert!(link.ends_with("#Trojan"), "{link}");
}

#[test]
fn amneziawg_link_accepts_uppercase_alias_fields() {
    let mut record = inbound("amneziawg");
    let interface = record.settings["interface"].as_object_mut().unwrap();
    interface.remove("jc");
    interface.insert("Jc".into(), json!(4));
    interface.insert("Jmin".into(), json!(40));
    interface.insert("Jmax".into(), json!(70));
    interface.insert("S1".into(), json!(15));
    interface.insert("S2".into(), json!(20));
    interface.insert("H1".into(), json!("100-200"));
    interface.insert("H2".into(), json!(300));
    interface.insert("H3".into(), json!(400));
    interface.insert("H4".into(), json!(500));
    let link = wireguard_link(&record, 7, "awg.example.test", "Germany").unwrap();
    assert!(link.contains("&jc=4&jmin=40&jmax=70&s1=15&s2=20"), "{link}");
    assert!(link.contains("&h1=100-200&h2=300&h3=400&h4=500"), "{link}");
}

#[test]
fn shadowsocks_v2rayng_outbound_normalizes_ipv6_hosts() {
    let record = InboundRecord {
        id: "ss-ws".into(),
        name: "SS WS".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "method": "2022-blake3-aes-256-gcm",
            "port": 8088,
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "transport": "websocket",
            "ws": {
                "host": "2001:db8::1",
                "path": "/ws",
                "client_port": 443,
                "tls": true
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({
                "username": "u123",
                "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
            }),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    };
    let outbound = shadowsocks_v2rayng_outbound(&record, 7, "SS WS").unwrap();
    assert_eq!(outbound["settings"]["address"], "2001:db8::1");
}

fn xray_record(protocol: &str, settings: Value) -> InboundRecord {
    InboundRecord {
        id: "xray-1".into(),
        name: "Xray".into(),
        protocol: protocol.into(),
        settings,
        enabled: true,
        generation: 1,
        nodes: vec!["node-1".into()],
        users: vec![InboundUserRecord {
            subscription_id: 7,
            credentials: json!({"uuid": "11111111-1111-4111-8111-111111111111"}),
            enabled: true,
        }],
        created_at: 0,
        updated_at: 0,
    }
}

#[test]
fn vless_ws_tls_link_uses_the_public_endpoint() {
    let record = xray_record(
        "vless",
        json!({
            "port": 8443,
            "network": "ws",
            "security": "tls",
            "client_host": "edge.example.test",
            "client_port": 443,
            "tls": {"server_name": "sni.example.test", "alpn": ["h2"]},
            "ws": {"host": "cdn.example.test", "path": "/stream"}
        }),
    );
    let link = vless_link(&record, 7, "origin.example.test", "Xray").unwrap();
    assert!(
        link.starts_with("vless://11111111-1111-4111-8111-111111111111@edge.example.test:443?"),
        "{link}"
    );
    assert!(link.contains("encryption=none"), "{link}");
    assert!(link.contains("security=tls"), "{link}");
    assert!(link.contains("type=ws"), "{link}");
    assert!(link.contains("path=%2Fstream"), "{link}");
    assert!(link.contains("host=cdn.example.test"), "{link}");
    assert!(link.contains("sni=sni.example.test"), "{link}");
    assert!(link.ends_with("#Xray"), "{link}");
}

#[test]
fn vmess_reality_xhttp_link_carries_reality_parameters() {
    let key = "qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY";
    let record = xray_record(
        "vmess",
        json!({
            "port": 443,
            "network": "xhttp",
            "security": "reality",
            "xhttp": {"host": "cdn.example.test", "path": "/x", "mode": "auto"},
            "reality": {
                "dest": "example.com:443",
                "server_names": ["example.com"],
                "private_key": key,
                "short_ids": ["0123456789abcdef"],
                "spider_x": "/"
            }
        }),
    );
    let link = vmess_link(&record, 7, "vpn.example.test", "Xray").unwrap();
    let encoded = link.strip_prefix("vmess://").unwrap();
    let payload: Value = serde_json::from_slice(&BASE64.decode(encoded).unwrap()).unwrap();
    assert_eq!(payload["add"], "cdn.example.test");
    assert_eq!(payload["port"], "443");
    assert_eq!(payload["id"], "11111111-1111-4111-8111-111111111111");
    assert_eq!(payload["net"], "xhttp");
    assert_eq!(payload["host"], "cdn.example.test");
    assert_eq!(payload["path"], "/x");
    assert_eq!(payload["type"], "auto");
    assert_eq!(payload["tls"], "reality");
    assert_eq!(payload["sni"], "example.com");
    assert_eq!(
        payload["pbk"],
        "xQbieZeOIaOKHWnxuYsv5bS4LpEplF-pa9CpmSqjhAo"
    );
    assert_eq!(payload["sid"], "0123456789abcdef");
}

#[test]
fn xray_group_link_uses_the_listener_group_port() {
    let record = xray_record(
        "vless",
        json!({
            "port": 443,
            "network": "tcp",
            "security": "none"
        }),
    );
    let link = vless_link_with_group(
        &record,
        7,
        "vpn.example.test",
        "Xray",
        Some(GroupEndpoint {
            port: 20443,
            address: None,
        }),
    )
    .unwrap();
    assert!(link.contains("@vpn.example.test:20443?"), "{link}");
}

#[test]
fn xray_engine_trojan_and_shadowsocks_links_use_shared_transport() {
    let key = "qMZUvkpk0WGUMX1H1cVIlvLjl37XLxCNL3htgsfdyFY";
    let trojan = xray_record(
        "trojan",
        json!({
            "engine": "xray",
            "port": 443,
            "network": "xhttp",
            "security": "reality",
            "client_host": "edge.example.test",
            "xhttp": {"host": "cdn.example.test", "path": "/t", "mode": "auto"},
            "reality": {
                "dest": "example.com:443",
                "server_names": ["example.com"],
                "private_key": key,
                "short_ids": ["0123456789abcdef"]
            }
        }),
    );
    let mut trojan = trojan;
    trojan.users[0].credentials = json!({"username": "t1", "password": "secret"});
    let link = trojan_link_with_group(&trojan, 7, "vpn.example.test", "Trojan", None).unwrap();
    assert!(
        link.starts_with("trojan://secret@edge.example.test:443?"),
        "{link}"
    );
    assert!(link.contains("security=reality"), "{link}");
    assert!(link.contains("type=xhttp"), "{link}");
    assert!(link.contains("sni=example.com"), "{link}");
    assert!(link.contains("pbk="), "{link}");

    let shadowsocks = xray_record(
        "shadowsocks",
        json!({
            "engine": "xray",
            "port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
            "network": "ws",
            "security": "tls",
            "client_host": "ss.example.test",
            "client_port": 443,
            "tls": {"server_name": "ss.example.test"},
            "ws": {"host": "cdn.example.test", "path": "/ss"}
        }),
    );
    let mut shadowsocks = shadowsocks;
    shadowsocks.users[0].credentials = json!({
        "username": "s1",
        "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
    });
    let link = shadowsocks_link(&shadowsocks, 7, "vpn.example.test", "SS").unwrap();
    assert!(
        link.starts_with("ss://2022-blake3-aes-128-gcm:qQln3GlVCZi5iJUObJVNCw%3D%3D:oE%2Fs2z9Q8EWORAB8B3UCxw%3D%3D@ss.example.test:443?plugin="),
        "{link}"
    );
    assert!(
        link.contains("v2ray-plugin%3Btls%3Bhost%3Dcdn.example.test%3Bpath%3D%2Fss%3Bmux%3D0"),
        "{link}"
    );
}

#[test]
fn xray_links_carry_advanced_tls_finalmask_and_new_transports() {
    let record = xray_record(
        "vless",
        json!({
            "port": 443,
            "network": "httpupgrade",
            "security": "tls",
            "client_host": "edge.example.test",
            "client_port": 443,
            "tls": {
                "server_name": "edge.example.test",
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "unsafe",
                "cipher_suites": "TLS_AES_128_GCM_SHA256",
                "pinned_peer_cert_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "verify_peer_cert_by_name": ["edge.example.test"],
                "ech_config_list": "AEhYQw==",
                "ech_force_query": "full"
            },
            "httpupgrade": {"host": "up.example.test", "path": "/up"},
            "finalmask": {
                "tcp": [
                    {"type": "filter", "settings": {"blockedSourceIPs": ["192.0.2.1"]}},
                    {"type": "fragment", "settings": {
                        "packets": "tlshello", "length": "100-200", "interval": "10-20", "max_split": "3-6"
                    }}
                ]
            },
            "fragment_settings": {"xray": {
                "packets": "tlshello", "length": "200-300", "interval": "20-30"
            }}
        }),
    );
    let link = vless_link(&record, 7, "origin.example.test", "Xray").unwrap();
    for expected in [
        "type=httpupgrade",
        "headerType=none",
        "path=%2Fup",
        "host=up.example.test",
        "fp=unsafe",
        "cs=TLS_AES_128_GCM_SHA256",
        "ech=AEhYQw%3D%3D",
        "echForceQuery=full",
        "fm=",
        "fragment=200-300%2C20-30%2Ctlshello",
    ] {
        assert!(link.contains(expected), "missing {expected:?} in {link}");
    }
    assert!(link.contains("pcs="), "{link}");
    assert!(link.contains("pinSHA256="), "{link}");
    assert!(link.contains("vcn=edge.example.test"), "{link}");
    assert!(!link.contains("filter"), "{link}");

    let vmess = xray_record(
        "vmess",
        json!({
            "port": 443,
            "network": "httpupgrade",
            "security": "tls",
            "tls": {
                "server_name": "edge.example.test",
                "fingerprint": "chrome",
                "ech_config_list": "AEhYQw==",
                "ech_force_query": "half"
            },
            "httpupgrade": {"host": "up.example.test", "path": "/up"},
            "finalmask": {"tcp": [{"type": "fragment", "settings": {
                "packets": "tlshello", "lengths": ["100-200"], "delays": ["10-20"]
            }}]}
        }),
    );
    let link = vmess_link(&vmess, 7, "origin.example.test", "Xray").unwrap();
    let encoded = link.strip_prefix("vmess://").unwrap();
    let payload: Value = serde_json::from_slice(&BASE64.decode(encoded).unwrap()).unwrap();
    assert_eq!(payload["net"], "httpupgrade");
    assert_eq!(payload["host"], "up.example.test");
    assert_eq!(payload["path"], "/up");
    assert_eq!(payload["fp"], "chrome");
    assert_eq!(payload["ech"], "AEhYQw==");
    assert_eq!(payload["echForceQuery"], "half");
    let fm: Value = serde_json::from_str(payload["fm"].as_str().unwrap()).unwrap();
    assert!(fm["tcp"][0]["settings"].get("maxSplit").is_none());
    assert_eq!(fm["tcp"][0]["settings"]["length"], "100-200");
}
