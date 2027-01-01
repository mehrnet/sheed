//! Xray VLESS/VMess inbound and subscription tests.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

use common::*;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tower::ServiceExt;

#[sqlx::test(migrations = "./migrations")]
async fn vless_and_vmess_inbounds_render_links_and_xray_outbounds(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;

    let vless_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "VLESS WS",
            "protocol": "vless",
            "settings": {
                "port": 8443,
                "network": "ws",
                "security": "tls",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": {"server_name": "edge.example.test", "alpn": ["h2"]},
                "ws": {"host": "cdn.example.test", "path": "/stream"}
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"uuid": "11111111-1111-4111-8111-111111111111"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;

    let vmess_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "VMess REALITY",
            "protocol": "vmess",
            "settings": {
                "port": 443,
                "network": "xhttp",
                "security": "reality",
                "xhttp": {"host": "cdn.example.test", "path": "/x", "mode": "auto"},
                "reality": {
                    "dest": "example.com:443",
                    "server_names": ["example.com"]
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"uuid": "22222222-2222-4222-8222-222222222222"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;

    let (status, detail) = action(
        &app,
        &token,
        "inbounds.get",
        json!({"inbound_id": vmess_id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let settings = &detail["settings"];
    assert!(
        settings["reality"]["private_key"]
            .as_str()
            .is_some_and(|value| !value.is_empty()),
        "{detail}"
    );
    assert!(
        settings["reality"]["short_ids"]
            .as_array()
            .is_some_and(|items| items.len() == 1),
        "{detail}"
    );

    let outbound_id = import_direct_outbound(&app, &token).await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Xray template",
            "description": "Xray protocols",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": true,
            "inbound_ids": [vless_id.clone(), vmess_id.clone()],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=base64"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    let vless = links
        .lines()
        .find(|line| line.starts_with("vless://"))
        .expect("vless link");
    assert!(vless.contains("@edge.example.test:443?"), "{vless}");
    assert!(vless.contains("security=tls"), "{vless}");
    assert!(vless.contains("type=ws"), "{vless}");
    assert!(vless.contains("path=%2Fstream"), "{vless}");
    assert!(vless.contains("host=cdn.example.test"), "{vless}");
    assert!(vless.contains("sni=edge.example.test"), "{vless}");
    let vmess = links
        .lines()
        .find(|line| line.starts_with("vmess://"))
        .expect("vmess link");
    let vmess_json: Value = serde_json::from_slice(
        &BASE64
            .decode(vmess.strip_prefix("vmess://").unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(vmess_json["net"], "xhttp");
    assert_eq!(vmess_json["tls"], "reality");
    assert_eq!(vmess_json["host"], "cdn.example.test");
    assert_eq!(vmess_json["path"], "/x");
    assert_eq!(vmess_json["sni"], "example.com");
    assert!(
        vmess_json["pbk"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=xray"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    let configs = configs.as_array().expect("xray config array");
    assert_eq!(configs.len(), 2, "{configs:?}");
    let vless_config = configs
        .iter()
        .find(|config| config["outbounds"][0]["protocol"] == "vless")
        .expect("vless xray config");
    let vless_out = &vless_config["outbounds"][0];
    assert_eq!(vless_out["settings"]["address"], "edge.example.test");
    assert_eq!(vless_out["settings"]["port"], 443);
    assert_eq!(
        vless_out["settings"]["id"],
        "11111111-1111-4111-8111-111111111111"
    );
    assert_eq!(vless_out["streamSettings"]["network"], "ws");
    assert_eq!(vless_out["streamSettings"]["security"], "tls");
    assert_eq!(vless_out["streamSettings"]["wsSettings"]["path"], "/stream");
    assert_eq!(
        vless_out["streamSettings"]["tlsSettings"]["serverName"],
        "edge.example.test"
    );
    let vmess_config = configs
        .iter()
        .find(|config| config["outbounds"][0]["protocol"] == "vmess")
        .expect("vmess xray config");
    let vmess_out = &vmess_config["outbounds"][0];
    assert_eq!(vmess_out["settings"]["address"], "cdn.example.test");
    assert_eq!(vmess_out["settings"]["port"], 443);
    assert_eq!(vmess_out["streamSettings"]["network"], "xhttp");
    assert_eq!(vmess_out["streamSettings"]["security"], "reality");
    assert_eq!(vmess_out["streamSettings"]["xhttpSettings"]["path"], "/x");
    assert_eq!(
        vmess_out["streamSettings"]["realitySettings"]["serverName"],
        "example.com"
    );
    assert!(
        vmess_out["streamSettings"]["realitySettings"]["publicKey"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn xray_inbound_rejects_duplicate_uuids_and_plain_reality(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let _ = create_empty_subscription(&app, &token, 2).await;
    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "Bad VLESS",
            "protocol": "vless",
            "settings": {
                "port": 443,
                "network": "tcp",
                "security": "reality",
                "reality": {}
            },
            "node_ids": [NODE_ID],
            "users": [],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");

    let (status, value) = action(
        &app,
        &token,
        "inbounds.import",
        json!({
            "name": "Duplicate VLESS",
            "protocol": "vless",
            "settings": {"port": 443, "network": "tcp", "security": "none"},
            "node_ids": [NODE_ID],
            "users": [
                {
                    "subscription_id": 1,
                    "credentials": {"uuid": "11111111-1111-4111-8111-111111111111"},
                    "enabled": true
                },
                {
                    "subscription_id": 2,
                    "credentials": {"uuid": "11111111-1111-4111-8111-111111111111"},
                    "enabled": true
                }
            ],
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[sqlx::test(migrations = "./migrations")]
async fn engine_xray_serves_trojan_shadowsocks_and_proxy_inbounds(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;

    let trojan_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "Trojan Xray",
            "protocol": "trojan",
            "settings": {
                "engine": "xray",
                "port": 443,
                "network": "xhttp",
                "security": "reality",
                "client_host": "trojan.example.test",
                "client_port": 443,
                "xhttp": {"host": "cdn.example.test", "path": "/t", "mode": "auto"},
                "reality": {
                    "dest": "example.com:443",
                    "server_names": ["example.com"]
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "t1", "password": "trojan-secret"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let shadowsocks_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "SS Xray",
            "protocol": "shadowsocks",
            "settings": {
                "engine": "xray",
                "port": 8388,
                "method": "2022-blake3-aes-128-gcm",
                "server_psk": "qQln3GlVCZi5iJUObJVNCw==",
                "network": "ws",
                "security": "tls",
                "client_host": "ss.example.test",
                "client_port": 8443,
                "tls": {"server_name": "ss.example.test"},
                "ws": {"host": "cdn.example.test", "path": "/ss"}
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {
                    "username": "s1",
                    "u_psk": "oE/s2z9Q8EWORAB8B3UCxw=="
                },
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let socks_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "SOCKS Xray",
            "protocol": "socks",
            "settings": {
                "engine": "xray",
                "port": 1080,
                "auth": "userpass",
                "udp": true
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "p1", "password": "proxy-secret"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let http_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "HTTP Xray",
            "protocol": "http",
            "settings": {"engine": "xray", "port": 8080, "auth": "userpass"},
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "p2", "password": "http-secret"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let mixed_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "Mixed Xray",
            "protocol": "mixed",
            "settings": {"engine": "xray", "port": 1081, "auth": "none"},
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "m1", "password": "mixed-secret"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;

    let outbound_id = import_direct_outbound(&app, &token).await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Engine Xray template",
            "description": "Existing protocols via Xray",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": true,
            "inbound_ids": [trojan_id, shadowsocks_id, socks_id, http_id, mixed_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=base64"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    let trojan = links
        .lines()
        .find(|line| line.starts_with("trojan://"))
        .expect("trojan link");
    assert!(
        trojan.starts_with("trojan://trojan-secret@trojan.example.test:443?"),
        "{trojan}"
    );
    assert!(trojan.contains("security=reality"), "{trojan}");
    assert!(trojan.contains("type=xhttp"), "{trojan}");
    let ss = links
        .lines()
        .find(|line| line.starts_with("ss://"))
        .expect("ss link");
    assert!(ss.contains("@ss.example.test:8443?plugin="), "{ss}");
    assert!(
        ss.contains("v2ray-plugin%3Btls%3Bhost%3Dcdn.example.test"),
        "{ss}"
    );
    assert!(
        links
            .lines()
            .any(|line| line.starts_with("socks5://p1:proxy-secret@vpn.test:1080")),
        "{links}"
    );
    assert!(
        links
            .lines()
            .any(|line| line.starts_with("http://p2:http-secret@vpn.test:8080")),
        "{links}"
    );
    assert!(
        links
            .lines()
            .any(|line| line.starts_with("socks5://vpn.test:1081")),
        "{links}"
    );
    assert!(
        links
            .lines()
            .any(|line| line.starts_with("http://vpn.test:1081")),
        "{links}"
    );

    let response = app
        .oneshot(
            request("GET", &format!("{base}?format=xray"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    let configs = configs.as_array().expect("xray config array");
    assert_eq!(configs.len(), 5, "{configs:?}");
    let outbound = |protocol: &str, port: u64| {
        configs
            .iter()
            .map(|config| &config["outbounds"][0])
            .find(|outbound| {
                outbound["protocol"] == protocol && outbound["settings"]["port"] == port
            })
            .unwrap_or_else(|| panic!("missing {protocol} outbound on {port}: {configs:?}"))
    };
    let trojan = outbound("trojan", 443);
    assert_eq!(trojan["settings"]["password"], "trojan-secret");
    assert_eq!(trojan["streamSettings"]["network"], "xhttp");
    assert_eq!(trojan["streamSettings"]["security"], "reality");
    let ss = outbound("shadowsocks", 8443);
    assert_eq!(ss["streamSettings"]["network"], "ws");
    assert_eq!(ss["streamSettings"]["security"], "tls");
    assert_eq!(
        ss["settings"]["password"],
        "qQln3GlVCZi5iJUObJVNCw==:oE/s2z9Q8EWORAB8B3UCxw=="
    );
    let socks = outbound("socks", 1080);
    assert_eq!(socks["settings"]["user"], "p1");
    assert_eq!(socks["settings"]["pass"], "proxy-secret");
    let http = outbound("http", 8080);
    assert_eq!(http["settings"]["user"], "p2");
    assert_eq!(http["settings"]["pass"], "http-secret");
    let mixed = outbound("socks", 1081);
    assert!(mixed["settings"].get("user").is_none(), "{mixed}");
}

#[sqlx::test(migrations = "./migrations")]
async fn xray_advanced_settings_flow_to_links_and_outbounds(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let inbound_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "VLESS advanced",
            "protocol": "vless",
            "settings": {
                "port": 443,
                "network": "xhttp",
                "security": "tls",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": {
                    "server_name": "edge.example.test",
                    "alpn": ["h2"],
                    "fingerprint": "chrome"
                },
                "xhttp": {
                    "host": "cdn.example.test",
                    "path": "/x",
                    "mode": "stream-up",
                    "sc_max_each_post_bytes": "100-200",
                    "xmux": {"max_concurrency": "4-8", "hKeepAlivePeriod": 0}
                },
                "finalmask": {
                    "tcp": [
                        {"type": "filter", "settings": {"blockedSourceIPs": ["192.0.2.1"]}},
                        {"type": "fragment", "settings": {
                            "packets": "tlshello", "lengths": ["100-200"], "delays": ["10-20"]
                        }}
                    ]
                },
                "fragment_settings": {"xray": {
                    "packets": "tlshello", "length": "200-300", "interval": "20-30"
                }},
                "mux": {"enabled": true, "concurrency": 8}
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"uuid": "11111111-1111-4111-8111-111111111111"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let outbound_id = import_direct_outbound(&app, &token).await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Advanced Xray template",
            "description": "Xray advanced",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": true,
            "inbound_ids": [inbound_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

    let response = app
        .clone()
        .oneshot(
            request("GET", &format!("{base}?format=base64"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    let link = links
        .lines()
        .find(|line| line.starts_with("vless://"))
        .expect("vless link");
    for expected in [
        "type=xhttp",
        "mode=stream-up",
        "fp=chrome",
        "fm=",
        "fragment=200-300%2C20-30%2Ctlshello",
    ] {
        assert!(link.contains(expected), "missing {expected:?} in {link}");
    }
    assert!(!link.contains("filter"), "{link}");

    let response = app
        .oneshot(
            request("GET", &format!("{base}?format=xray"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    let configs = configs.as_array().unwrap();
    assert_eq!(configs.len(), 1);
    let outbounds = configs[0]["outbounds"].as_array().unwrap();
    assert_eq!(outbounds[0]["protocol"], "vless");
    assert_eq!(outbounds[0]["mux"]["enabled"], true);
    assert_eq!(outbounds[0]["mux"]["concurrency"], 8);
    let stream = &outbounds[0]["streamSettings"];
    assert_eq!(stream["network"], "xhttp");
    assert_eq!(
        stream["xhttpSettings"]["extra"]["scMaxEachPostBytes"],
        "100-200"
    );
    assert_eq!(
        stream["xhttpSettings"]["extra"]["xmux"]["maxConcurrency"],
        "4-8"
    );
    assert_eq!(stream["sockopt"]["dialerProxy"], "dialer");
    assert_eq!(stream["finalmask"]["tcp"].as_array().unwrap().len(), 1);
    assert_eq!(stream["finalmask"]["tcp"][0]["type"], "fragment");
    assert_eq!(outbounds[1]["tag"], "dialer");
    assert_eq!(outbounds[1]["protocol"], "freedom");
    assert_eq!(outbounds[1]["settings"]["fragment"]["interval"], "20-30");
}

#[sqlx::test(migrations = "./migrations")]
async fn v2rayng_gets_share_links_when_xray_json_is_not_required(pool: sqlx::PgPool) {
    let (app, token) = subscription_app(&pool, &"44".repeat(32), "vpn.test").await;
    let vless_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "VLESS WS TLS",
            "protocol": "vless",
            "settings": {
                "port": 8443,
                "network": "ws",
                "security": "tls",
                "client_host": "edge.example.test",
                "client_port": 443,
                "tls": {"server_name": "edge.example.test", "alpn": ["http/1.1"]},
                "ws": {"host": "edge.example.test", "path": "/api/v1/stream"}
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"uuid": "11111111-1111-4111-8111-111111111111"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let trojan_id = import_inbound_id(
        &app,
        &token,
        json!({
            "name": "Trojan WS TLS",
            "protocol": "trojan",
            "settings": {
                "port": 28443,
                "transport": "websocket",
                "ws": {
                    "host": "trojan.example.test",
                    "path": "/api/v1/trojan",
                    "client_port": 443,
                    "tls": true
                }
            },
            "node_ids": [NODE_ID],
            "users": [{
                "subscription_id": 1,
                "credentials": {"username": "t1", "password": "trojan-secret"},
                "enabled": true
            }],
            "enabled": true
        }),
    )
    .await;
    let outbound_id = import_direct_outbound(&app, &token).await;
    let (_, granted) = import_and_apply_template(
        &app,
        &token,
        json!({
            "name": "Standard Xray links template",
            "description": "VLESS and Trojan WS TLS",
            "quota_bytes": 10737418240u64,
            "validity_seconds": 2592000,
            "burnable": true,
            "inbound_ids": [vless_id, trojan_id],
            "outbound_ids": [outbound_id.clone()],
            "enabled": true
        }),
        1,
    )
    .await;
    set_default_route(&app, &token, 1, &outbound_id).await;
    let base = subscription_path(granted["subscription_url"].as_str().unwrap());

    let response = app
        .clone()
        .oneshot(
            request("GET", &base)
                .header("user-agent", "v2rayNG/1.10.12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let payload = body_text(response).await;
    let links = String::from_utf8(BASE64.decode(payload.trim()).unwrap()).unwrap();
    assert!(links.contains("vless://"), "{links}");
    assert!(links.contains("trojan://"), "{links}");

    let response = app
        .oneshot(
            request("GET", &format!("{base}?format=xray"))
                .header("user-agent", "v2rayNG/1.10.12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let configs: Value = serde_json::from_str(&body_text(response).await).unwrap();
    assert_eq!(configs.as_array().unwrap().len(), 2);
}
