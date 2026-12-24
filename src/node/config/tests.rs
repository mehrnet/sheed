use super::*;

#[test]
fn relative_paths_resolve_against_the_node_root() {
    let root = Path::new("/srv/node1");
    assert_eq!(resolve(root, "state"), PathBuf::from("/srv/node1/state"));
    assert_eq!(
        resolve(root, "/var/lib/node1"),
        PathBuf::from("/var/lib/node1")
    );
}

#[test]
fn shadowsocks_default_args_match_the_pinned_core() {
    let defaults = DataPlaneSection::default();
    assert_eq!(
        defaults.shadowsocks_args,
        vec![
            "-logLevel".to_owned(),
            "error".to_owned(),
            "-confPath".to_owned()
        ]
    );
}

#[test]
fn control_address_accepts_tls_and_plain_forms() {
    assert_eq!(
        control_address("tls://panel.example:54331").unwrap(),
        ("panel.example:54331", "panel.example".to_owned())
    );
    assert_eq!(
        control_address("panel.example:54331").unwrap(),
        ("panel.example:54331", "panel.example".to_owned())
    );
    assert!(control_address("").is_err());
}

#[test]
fn config_roundtrips() {
    let mut config = Config::default();
    let id = crate::id::new();
    config.node.id = Some(id);
    config.node.name = "node-7".into();
    config.data_plane.kind = DataPlaneKind::Wireguard;
    let parsed: Config = toml::from_str(&config.to_toml().unwrap()).unwrap();
    assert_eq!(parsed.node.id, Some(id));
    assert_eq!(parsed.node.name, "node-7");
    assert_eq!(parsed.data_plane.kind, DataPlaneKind::Wireguard);
    assert_eq!(parsed.data_plane.desired_state, "state/desired-state.json");
}

#[test]
fn l2tp_data_plane_uses_default_config_paths() {
    let config: Config = toml::from_str(
        r#"
[data_plane]
kind = "l2tp"
"#,
    )
    .unwrap();
    assert_eq!(config.data_plane.kind, DataPlaneKind::L2tp);
    assert_eq!(config.data_plane.l2tp_config, "state/l2tp.conf");
    assert_eq!(config.data_plane.l2tp_secrets, "state/l2tp-chap-secrets");
    assert_eq!(config.data_plane.l2tp_binary, "accel-pppd");
}

#[test]
fn amneziawg_data_plane_uses_default_config_path() {
    let config: Config = toml::from_str(
        r#"
[data_plane]
kind = "amneziawg"
"#,
    )
    .unwrap();
    assert_eq!(config.data_plane.kind, DataPlaneKind::Amneziawg);
    assert_eq!(config.data_plane.amneziawg_config, "state/amneziawg.conf");
    assert!(!config.data_plane.apply);
}

#[test]
fn kinds_run_multiple_cores_and_drop_none() {
    let config: Config = toml::from_str(
        r#"
[data_plane]
kind = "wireguard"
kinds = ["wireguard", "openvpn", "none", "openvpn"]
"#,
    )
    .unwrap();
    assert_eq!(
        config.data_plane.effective_kinds(),
        vec![DataPlaneKind::Openvpn, DataPlaneKind::Wireguard]
    );
}

#[test]
fn empty_kinds_fall_back_to_kind() {
    let config: Config = toml::from_str(
        r#"
[data_plane]
kind = "openvpn"
"#,
    )
    .unwrap();
    assert_eq!(
        config.data_plane.effective_kinds(),
        vec![DataPlaneKind::Openvpn]
    );
}

#[test]
fn existing_config_without_data_plane_uses_control_only_default() {
    let config: Config = toml::from_str(
        r#"
[node]
name = "node-1"
"#,
    )
    .unwrap();
    assert_eq!(config.data_plane.kind, DataPlaneKind::None);
}

#[test]
fn replica_tls_configuration_requires_a_complete_certificate_pair() {
    let mut replica = ReplicaSection::default();
    assert!(replica.validate().is_ok());
    assert!(!replica.has_tls());

    replica.tls_cert = "certs/replica.crt".into();
    assert!(replica.validate().is_err());
    replica.tls_key = "certs/replica.key".into();
    assert!(replica.validate().is_ok());
    assert!(replica.has_tls());

    replica.tls_client_ca = "certs/replica-client-ca.crt".into();
    assert!(replica.validate().is_ok());
    replica.tls_key.clear();
    assert!(replica.validate().is_err());

    let plain = ReplicaSection {
        tls_client_ca: "certs/client-ca.crt".into(),
        ..ReplicaSection::default()
    };
    assert!(plain.validate().is_err());
}
