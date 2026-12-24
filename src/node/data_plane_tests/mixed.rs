use super::*;

#[test]
fn projection_runs_multiple_core_kinds() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_kinds(
        dir.path(),
        crate::id::Id::from(7u128),
        vec![DataPlaneKind::Wireguard, DataPlaneKind::Openvpn],
    );
    let metrics = projection.core_metrics(0);
    assert_eq!(metrics.len(), 2);
    assert_eq!(metrics[0].core, "wireguard");
    assert_eq!(metrics[1].core, "openvpn");
    assert!(!metrics[0].running);
    assert!(!metrics[1].running);
}

#[test]
fn l2tp_and_ikev2_cannot_share_strongswan() {
    let dir = tempdir().unwrap();
    let error = Projection::with_paths(
        crate::id::Id::from(7u128),
        vec![DataPlaneKind::L2tp, DataPlaneKind::Ikev2],
        test_paths(dir.path()),
        test_commands(),
        false,
    )
    .err()
    .expect("l2tp+ikev2 must be rejected");
    assert!(error.to_string().contains("cannot enable l2tp and ikev2"));
}

#[test]
fn trojan_planner_is_side_effect_free() {
    let dir = tempdir().unwrap();
    let mut projection = Projection::with_paths(
        crate::id::Id::from(7u128),
        vec![DataPlaneKind::Trojan],
        test_paths(dir.path()),
        test_commands(),
        false,
    )
    .unwrap()
    .unwrap();
    projection.inbounds = Some(InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "trojan-in".into(),
            name: "Trojan".into(),
            protocol: "trojan".into(),
            enabled: true,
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
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({"username": "u1", "password": "pw"}).to_string(),
            }],
        }],
    });
    projection.groups = vec![crate::control::ListenerGroup {
        inbound_id: "trojan-in".into(),
        outbound_id: "direct".into(),
        port: 28443,
        address: String::new(),
        fwmark: 10_028_443,
    }];
    projection.routes = vec![PolicyRoute {
        subscription_id: 1,
        fwmark: 1,
        inbound_id: Some("trojan-in".into()),
        outbound_id: "direct".into(),
        blackhole: false,
    }];
    let plan = super::trojan::plan(&projection).unwrap();
    assert!(matches!(plan, super::plan::ProtocolPlan::Apply(groups) if groups.len() == 1));
    assert!(!dir.path().join("state/trojan-28443.json").exists());
}
