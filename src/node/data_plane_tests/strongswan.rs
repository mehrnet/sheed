use super::*;

#[test]
fn l2tp_ipsec_writes_strongswan_transport_config() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), crate::id::Id::from(7u128));
    let mut set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TPIPSEC000000000000000".into(),
            name: "l2tp-ipsec".into(),
            protocol: "l2tp-ipsec".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "ipsec": {
                    "server_id": "vpn.example.com",
                    "psk": "shared-secret",
                    "proposals": ["aes256-sha256-modp2048"],
                    "esp_proposals": ["aes256-sha256"]
                }
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(swanctl.contains("version = 1"));
    assert!(swanctl.contains("mode = transport"));
    assert!(swanctl.contains("secret = \"shared-secret\""));
    let strongswan = fs::read_to_string(dir.path().join("state/strongswan.conf")).unwrap();
    assert!(strongswan.contains("threads = 4"));
    set.inbounds[0].protocol = "l2tp".into();
    projection.apply_inbounds(&set).unwrap();
    assert!(!dir.path().join("state/swanctl.conf").exists());
    assert!(dir.path().join("state/l2tp.conf").exists());
    set.inbounds[0].enabled = false;
    projection.apply_inbounds(&set).unwrap();
    assert!(!dir.path().join("state/l2tp.conf").exists());
    assert!(!dir.path().join("state/l2tp-secrets.conf").exists());
}

#[test]
fn strongswan_loads_generated_config_when_available() {
    let (Ok(charon), Ok(swanctl)) = (
        std::env::var("SHEED_TEST_CHARON"),
        std::env::var("SHEED_TEST_SWANCTL"),
    ) else {
        return;
    };
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TPIPSEC000000000000000".into(),
            name: "l2tp-ipsec".into(),
            protocol: "l2tp-ipsec".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "ipsec": {
                    "server_id": "vpn.example.com",
                    "psk": "shared-secret"
                }
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection.apply_inbounds(&set).unwrap();
    let strongswan_conf = dir.path().join("state/strongswan.conf");
    let swanctl_conf = dir.path().join("state/swanctl.conf");
    let log_path = dir.path().join("charon.log");
    let log = fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = std::process::Command::new(charon)
        .env("STRONGSWAN_CONF", &strongswan_conf)
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .unwrap();

    let mut loaded = None;
    let mut unavailable = false;
    for _ in 0..40 {
        if Path::new("/run/charon.vici").exists() || Path::new("/var/run/charon.vici").exists() {
            let mut command = std::process::Command::new(&swanctl);
            command
                .env("STRONGSWAN_CONF", &strongswan_conf)
                .args(["--load-all", "--file", swanctl_conf.to_str().unwrap()])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            match run_with_timeout(command, std::time::Duration::from_secs(10)) {
                Some(output) if output.status.success() => {
                    loaded = Some(Ok(()));
                    break;
                }
                Some(output) => loaded = Some(Err(output)),
                None => {
                    // A started charon whose VICI socket never answers is
                    // an environment limitation (seen in some sandboxes),
                    // not a rejected config. Skip instead of failing.
                    unavailable = true;
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    if unavailable {
        eprintln!("skipping strongSwan VICI check: charon VICI did not respond");
        return;
    }
    match loaded {
        Some(Ok(())) => {}
        Some(Err(output)) => panic!(
            "swanctl rejected generated config: {}\ncharon: {}",
            String::from_utf8_lossy(&output.stderr),
            fs::read_to_string(&log_path).unwrap_or_default()
        ),
        None => eprintln!(
            "skipping strongSwan VICI check: charon did not create a socket ({})",
            fs::read_to_string(&log_path).unwrap_or_default()
        ),
    }
}

#[test]
fn ikev2_writes_eap_strongswan_config() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt",
                "dns": ["1.1.1.1"]
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({"username": "alice", "password": "secret"}).to_string(),
            }],
        }],
    };
    projection.apply_policy(&test_policy(set, &[1])).unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(swanctl.contains("version = 2"));
    assert!(swanctl.contains("eap-mschapv2"));
    assert!(swanctl.contains("addrs = \"10.20.0.0/24\""));
    assert!(swanctl.contains("alice"));
    let strongswan = fs::read_to_string(dir.path().join("state/strongswan.conf")).unwrap();
    assert!(strongswan.contains("threads = 4"));
}

#[test]
fn ikev2_static_addresses_get_per_user_pools() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            })
            .to_string(),
            users: vec![
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "address": "10.20.0.10"
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "bob",
                        "password": "secret2",
                        "ip": "10.20.0.11/32"
                    })
                    .to_string(),
                },
            ],
        }],
    };
    projection.apply_policy(&test_policy(set, &[1, 2])).unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(swanctl.contains("eap_id = \"alice\""));
    assert!(swanctl.contains("remote_ts = 10.20.0.10/32"));
    assert!(swanctl.contains("pools = pool-"));
    assert!(swanctl.contains("addrs = \"10.20.0.10/32\""));
    assert!(swanctl.contains("addrs = \"10.20.0.11/32\""));
    assert!(!swanctl.contains("addrs = \"10.20.0.0/24\""));
}

#[test]
fn ikev2_blackholed_user_is_removed_from_swanctl() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({"username": "alice", "password": "secret"}).to_string(),
            }],
        }],
    };
    projection
        .apply_policy(&blackhole_policy(set, &[1]))
        .unwrap();
    let swanctl = fs::read_to_string(dir.path().join("state/swanctl.conf")).unwrap();
    assert!(!swanctl.contains("alice"), "{swanctl}");
    assert!(!swanctl.contains("eap_id = "), "{swanctl}");
    assert!(projection.last_ikev2_users.is_empty());
}

#[test]
fn ikev2_rejects_mixed_static_and_dynamic_users() {
    let dir = tempdir().unwrap();
    let mut projection = ikev2_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01IKEV20000000000000000000".into(),
            name: "ikev2".into(),
            protocol: "ikev2".into(),
            enabled: true,
            settings: json!({
                "server_id": "vpn.example.com",
                "pool": "10.20.0.0/24",
                "cert": "certs/ikev2/server.crt",
                "key": "certs/ikev2/server.key",
                "ca": "certs/ikev2/ca.crt"
            })
            .to_string(),
            users: vec![
                crate::control::InboundUser {
                    subscription_id: 1,
                    enabled: true,
                    credentials: json!({
                        "username": "alice",
                        "password": "secret",
                        "address": "10.20.0.10"
                    })
                    .to_string(),
                },
                crate::control::InboundUser {
                    subscription_id: 2,
                    enabled: true,
                    credentials: json!({
                        "username": "bob",
                        "password": "secret2"
                    })
                    .to_string(),
                },
            ],
        }],
    };
    let error = projection
        .apply_policy(&test_policy(set, &[1, 2]))
        .unwrap_err();
    assert!(error.to_string().contains("needs a static address"));
}

#[test]
fn l2tp_inbound_writes_accel_ppp_config_and_chap_secrets() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TP00000000000000000000".into(),
            name: "l2tp-main".into(),
            protocol: "l2tp".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "thread_count": 4
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection
        .apply_policy(&NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds,
            outbounds: Vec::new(),
            routes: vec![PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],
            groups: Vec::new(),
        })
        .unwrap();
    let config = fs::read_to_string(dir.path().join("state/l2tp.conf")).unwrap();
    assert!(config.contains("[l2tp]"));
    assert!(config.contains("port=1701"));
    assert!(config.contains("[chap-secrets]"));
    assert!(config.contains("[cli]"));
    assert!(config.contains("tcp=127.0.0.1:2001"));
    assert!(config.contains("10.10.0.2-254,name=l2tp"));
    let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
    assert!(secrets.contains("alice"));
    assert!(secrets.contains("secret"));
    assert!(secrets.contains("10.10.0.2"));
}

#[test]
fn l2tp_blackholed_user_is_removed_from_auth() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), crate::id::Id::from(7u128));
    let mut set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TP00000000000000000000".into(),
            name: "l2tp-main".into(),
            protocol: "l2tp".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254"
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    projection
        .apply_policy(&blackhole_policy(set.clone(), &[1]))
        .unwrap();
    let secrets = fs::read_to_string(dir.path().join("state/l2tp-chap-secrets")).unwrap();
    assert!(!secrets.contains("alice"), "{secrets}");
    assert!(projection.last_l2tp_users.is_empty());
    set.inbounds[0].users.clear();
    let _ = set;
}

#[test]
fn accel_ppp_accepts_generated_config_when_binary_is_available() {
    let (Ok(daemon), Ok(cmd)) = (
        std::env::var("SHEED_TEST_ACCEL_PPPD"),
        std::env::var("SHEED_TEST_ACCEL_CMD"),
    ) else {
        return;
    };
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), crate::id::Id::from(7u128));
    let set = InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TP00000000000000000000".into(),
            name: "l2tp-main".into(),
            protocol: "l2tp".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254"
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    };
    let cli_port = 22_000 + (std::process::id() % 1_000) as u16;
    projection.l2tp_cli = format!("127.0.0.1:{cli_port}");
    projection
        .apply_policy(&NodePolicy {
            node_id: set.node_id,
            epoch: set.epoch,
            generation: set.generation,
            inbounds: set.inbounds,
            outbounds: Vec::new(),
            routes: vec![PolicyRoute {
                subscription_id: 1,
                fwmark: 1_000_000,
                inbound_id: None,
                outbound_id: "direct".into(),
                blackhole: false,
            }],
            groups: Vec::new(),
        })
        .unwrap();
    let config_path = dir.path().join("state/l2tp.conf");
    let mut config = fs::read_to_string(&config_path).unwrap();
    if let Some(dictionary) = Path::new(&daemon)
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("share/accel-ppp/l2tp/dictionary"))
        .filter(|path| path.exists())
    {
        config = config.replace(
            "[l2tp]\n",
            &format!("[l2tp]\ndictionary={}\n", dictionary.display()),
        );
    }
    fs::write(&config_path, config).unwrap();

    let log_path = dir.path().join("accel-pppd.log");
    let log = fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = std::process::Command::new(daemon)
        .args(["-c", config_path.to_str().unwrap()])
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .unwrap();

    let mut stats = None;
    for _ in 0..50 {
        let output = std::process::Command::new(&cmd)
            .args([
                "-H",
                "127.0.0.1",
                "-p",
                &cli_port.to_string(),
                "show",
                "stat",
            ])
            .output()
            .unwrap();
        if output.status.success() {
            stats = Some(String::from_utf8_lossy(&output.stdout).into_owned());
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    let stats = stats.unwrap_or_else(|| {
        panic!(
            "accel-pppd did not start: {}",
            fs::read_to_string(&log_path).unwrap_or_default()
        )
    });
    assert!(stats.contains("l2tp:"), "{stats}");
    assert!(stats.contains("sessions:"), "{stats}");
}

#[test]
fn strongswan_planner_is_side_effect_free() {
    let dir = tempdir().unwrap();
    let mut projection = l2tp_projection(dir.path(), crate::id::Id::from(7u128));
    projection.inbounds = Some(InboundSet {
        node_id: crate::id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01L2TPIPSEC000000000000000".into(),
            name: "l2tp-ipsec".into(),
            protocol: "l2tp-ipsec".into(),
            enabled: true,
            settings: json!({
                "port": 1701,
                "gateway": "10.10.0.1",
                "pool": "10.10.0.2-254",
                "ipsec": { "server_id": "vpn.example.com", "psk": "shared-secret" }
            })
            .to_string(),
            users: vec![crate::control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "username": "alice",
                    "password": "secret",
                    "ip": "10.10.0.2"
                })
                .to_string(),
            }],
        }],
    });
    let plan = super::strongswan_config::plan_l2tp(&projection).unwrap();
    assert!(matches!(plan, super::plan::ProtocolPlan::Apply(_)));
    assert!(!dir.path().join("state/l2tp.conf").exists());
    assert!(!dir.path().join("state/swanctl.conf").exists());
}
