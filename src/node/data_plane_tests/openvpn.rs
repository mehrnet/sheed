use super::*;

#[test]
fn outbound_openvpn_writes_config_and_auth_file() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), crate::id::Id::from(7u128));
    let policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![],
        outbounds: vec![crate::control::OutboundSpec {
            id: "ovpn-out".into(),
            name: "OpenVPN out".into(),
            protocol: "openvpn".into(),
            enabled: true,
            settings: json!({
                "device": "sheedovpn0",
                "config": "client\nremote vpn.example.com 1194\nproto udp\n",
                "username": "alice",
                "password": "secret"
            })
            .to_string(),
        }],
        routes: vec![],

        groups: Vec::new(),
    };
    projection.apply_policy(&policy).unwrap();
    let config = fs::read_to_string(dir.path().join("state/outbounds/sheedovpn0.ovpn")).unwrap();
    assert!(config.contains("remote vpn.example.com 1194"));
    let auth = fs::read_to_string(dir.path().join("state/outbounds/sheedovpn0.auth")).unwrap();
    assert_eq!(auth, "alice\nsecret\n");
}

#[test]
fn openvpn_inbound_writes_config_auth_and_ccd() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
    projection
        .apply_policy(&test_policy(openvpn_set(), &[1, 2]))
        .unwrap();
    let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
    assert!(config.contains("server 10.8.0.0 255.255.255.0"));
    assert!(config.contains("management 127.0.0.1 7505"));
    assert!(config.contains("ccd-exclusive"));
    assert!(config.contains("push \"redirect-gateway def1 bypass-dhcp\""));
    assert!(config.contains("push \"dhcp-option DNS 1.1.1.1\""));
    assert!(config.contains("username-as-common-name"));
    assert!(config.contains("auth-user-pass-verify"));
    assert!(config.contains("client-config-dir"));
    let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
    assert!(auth.contains("\"alice\""));
    assert!(auth.contains("\"bob\""));
    assert!(auth.contains("\"sha256\""));
    let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd/alice")).unwrap();
    assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
}

#[test]
fn openvpn_status_bytes_sum_v1_and_v2_clients() {
    let v1 = "OpenVPN CLIENT LIST\n\
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n\
alice,1.2.3.4:1,100,200,2026-12-09 06:58:33\n\
bob,5.6.7.8:1,300,400,2026-12-09 06:58:34\n\
10.8.0.2,alice,1.2.3.4:1,2026-12-09 06:58:42\n";
    let v2 = "TITLE,OpenVPN\n\
CLIENT_LIST,alice,1.2.3.4:1,10.8.0.2,,100,200,now,1,UNDEF,0,0\n\
CLIENT_LIST,bob,5.6.7.8:1,10.8.0.3,,300,400,now,2,UNDEF,0,0\n";
    for (name, body) in [("v1", v1), ("v2", v2)] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("openvpn.status.log");
        fs::write(&path, body).unwrap();
        let mut total = (0u64, 0u64);
        add_openvpn_status(&path, &mut total);
        assert_eq!(total, (400, 600), "{name}");
    }
}

#[test]
fn openvpn_usage_maps_v1_and_v2_usernames_to_subscriptions() {
    let v1 = "OpenVPN CLIENT LIST\n\
Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n\
alice,1.2.3.4:1,100,200,2026-12-09 06:58:33\n\
bob,5.6.7.8:1,300,400,2026-12-09 06:58:34\n\
END\n";
    let v2 = "TITLE,OpenVPN\n\
CLIENT_LIST,alice,1.2.3.4:1,10.8.0.2,,100,200,now,1,UNDEF,0,0\n\
CLIENT_LIST,bob,5.6.7.8:1,10.8.0.3,,300,400,now,2,UNDEF,0,0\n";
    for (name, body) in [("v1", v1), ("v2", v2)] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("openvpn.status.log");
        fs::write(&path, body).unwrap();
        let users = BTreeMap::from([("alice".to_string(), 1), ("bob".to_string(), 2)]);
        let mut raw = BTreeMap::new();
        add_openvpn_usage(&path, &users, &mut raw);
        assert_eq!(raw[&1], 300, "{name}");
        assert_eq!(raw[&2], 700, "{name}");
    }
}

#[test]
fn openvpn_groups_render_one_server_per_outbound() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
    let inbound = openvpn_set().inbounds.into_iter().next().unwrap();
    let mut policy = NodePolicy {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![inbound],
        outbounds: vec![
            crate::control::OutboundSpec {
                id: "eu".into(),
                name: "EU".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
            crate::control::OutboundSpec {
                id: "us".into(),
                name: "US".into(),
                protocol: "direct".into(),
                enabled: true,
                settings: "{}".into(),
            },
        ],
        routes: vec![
            PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000,
                inbound_id: None,
                outbound_id: "eu".into(),
                blackhole: false,
            },
            PolicyRoute {
                subscription_id: 2,
                fwmark: 2_000,
                inbound_id: None,
                outbound_id: "us".into(),
                blackhole: false,
            },
        ],
        groups: vec![
            crate::control::ListenerGroup {
                inbound_id: "01OVPN00000000000000000000".into(),
                outbound_id: "eu".into(),
                port: 1194,
                address: "10.8.0.0/24".into(),

                fwmark: 0,
            },
            crate::control::ListenerGroup {
                inbound_id: "01OVPN00000000000000000000".into(),
                outbound_id: "us".into(),
                port: 1195,
                address: "10.8.1.0/24".into(),

                fwmark: 0,
            },
        ],
    };
    projection.apply_policy(&policy).unwrap();

    let eu = fs::read_to_string(dir.path().join("state/openvpn-1194.conf")).unwrap();
    assert!(eu.contains("port 1194"), "{eu}");
    assert!(eu.contains("server 10.8.0.0 255.255.255.0"), "{eu}");
    let alice = fs::read_to_string(dir.path().join("state/openvpn-ccd-1194/alice")).unwrap();
    assert_eq!(alice, "ifconfig-push 10.8.0.2 255.255.255.0\n");
    assert!(!dir.path().join("state/openvpn-ccd-1194/bob").exists());

    let us = fs::read_to_string(dir.path().join("state/openvpn-1195.conf")).unwrap();
    assert!(us.contains("port 1195"), "{us}");
    assert!(us.contains("server 10.8.1.0 255.255.255.0"), "{us}");
    let bob = fs::read_to_string(dir.path().join("state/openvpn-ccd-1195/bob")).unwrap();
    assert_eq!(bob, "ifconfig-push 10.8.1.3 255.255.255.0\n");
    assert!(!dir.path().join("state/openvpn-ccd-1195/alice").exists());
    assert_eq!(projection.openvpn_groups.len(), 2);

    // Falling back to the single listener must stop and remove every grouped
    // server so blackholed/unassigned users cannot keep using old ports.
    policy
        .routes
        .iter_mut()
        .for_each(|route| route.blackhole = true);
    policy.groups.clear();
    projection.apply_policy(&policy).unwrap();
    assert!(projection.openvpn_groups.is_empty());
    assert!(!dir.path().join("state/openvpn-1194.conf").exists());
    assert!(!dir.path().join("state/openvpn-1195.conf").exists());
    assert!(!dir.path().join("state/openvpn-ccd-1194").exists());
    assert!(!dir.path().join("state/openvpn-ccd-1195").exists());
    assert!(dir.path().join("state/openvpn.conf").exists());
}

#[test]
fn openvpn_auth_modes_control_config() {
    // (mode, client_cert, require_cert, auth_helper)
    let cases = [
        ("user_pass", false, false, true),
        ("cert", true, true, false),
        ("both", true, true, true),
        ("none", false, false, false),
    ];
    for (mode, client_cert, require_cert, auth_helper) in cases {
        let dir = tempdir().unwrap();
        let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
        let mut set = openvpn_set();
        set.inbounds[0].settings = json!({
            "port": 1194,
            "proto": "udp",
            "dev": "tun0",
            "server": "10.8.0.0 255.255.255.0",
            "ca": "certs/openvpn/ca.crt",
            "cert": "certs/openvpn/server.crt",
            "key": "certs/openvpn/server.key",
            "auth_mode": mode,
            "client_cert": client_cert
        })
        .to_string();
        projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
        let config = fs::read_to_string(dir.path().join("state/openvpn.conf")).unwrap();
        assert_eq!(
            config.contains("verify-client-cert require"),
            require_cert,
            "{mode}: {config}"
        );
        assert_eq!(
            config.contains("auth-user-pass-verify"),
            auth_helper,
            "{mode}: {config}"
        );
        assert_eq!(
            config.contains("username-as-common-name"),
            mode == "user_pass",
            "{mode}: {config}"
        );
        let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
        assert_eq!(auth.contains("\"alice\""), auth_helper, "{mode}: {auth}");
        let ccd = dir.path().join("state/openvpn-ccd/alice");
        assert_eq!(ccd.exists(), mode != "none", "{mode}");
    }
}

#[test]
fn openvpn_uses_panel_issued_pem_material_and_client_certs() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
    let mut set = openvpn_set();
    set.inbounds[0].settings = json!({
        "port": 1194,
        "proto": "udp",
        "dev": "tun0",
        "server": "10.8.0.0 255.255.255.0",
        "ca_pem": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
        "cert_pem": "-----BEGIN CERTIFICATE-----\nSERVER\n-----END CERTIFICATE-----",
        "key_pem": "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----",
        "tls_crypt_key": "-----BEGIN OpenVPN Static key V1-----\n00112233445566778899aabbccddeeff\n-----END OpenVPN Static key V1-----",
        "client_cert": true
    })
    .to_string();
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();

    let state = dir.path().join("state");
    let config = fs::read_to_string(state.join("openvpn.conf")).unwrap();
    assert!(config.contains("verify-client-cert require"), "{config}");
    assert!(!config.contains("username-as-common-name"), "{config}");
    assert!(config.contains("tls-crypt"), "{config}");
    assert!(config.contains("openvpn-ca.crt"), "{config}");
    assert!(state.join("openvpn-ca.crt").exists());
    assert!(state.join("openvpn-server.crt").exists());
    assert!(state.join("openvpn-server.key").exists());
    assert!(state.join("openvpn-tls-crypt.key").exists());
}

#[test]
fn openvpn_user_removal_updates_auth_and_ccd_without_config_restart() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
    projection
        .apply_policy(&test_policy(openvpn_set(), &[1, 2]))
        .unwrap();
    let mut set = openvpn_set();
    set.inbounds[0].users.pop();
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
    let auth = fs::read_to_string(dir.path().join("state/openvpn-auth.json")).unwrap();
    assert!(auth.contains("\"alice\""));
    assert!(!auth.contains("\"bob\""));
    assert!(!dir.path().join("state/openvpn-ccd/bob").exists());
}

#[test]
fn disabled_openvpn_inbound_stops_listener_and_removes_configs() {
    let dir = tempdir().unwrap();
    let mut projection = openvpn_projection(dir.path(), crate::id::Id::from(7u128));
    let mut set = openvpn_set();
    projection
        .apply_policy(&test_policy(set.clone(), &[1, 2]))
        .unwrap();
    assert!(dir.path().join("state/openvpn.conf").exists());
    set.inbounds[0].enabled = false;
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
    assert!(!dir.path().join("state/openvpn.conf").exists());
    assert!(!dir.path().join("state/openvpn-auth.json").exists());
    assert!(!dir.path().join("state/openvpn-ccd").exists());
}
