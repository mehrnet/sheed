use super::*;

fn generate_key(program: &str, path: Option<&str>) -> Option<String> {
    let mut command = std::process::Command::new(program);
    if let Some(path) = path {
        let old = std::env::var("PATH").unwrap_or_default();
        command.env("PATH", format!("{path}:{old}"));
    }
    let output = command.arg("genkey").output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn public_key(program: &str, private: &str, path: Option<&str>) -> Option<String> {
    use std::io::Write;
    let mut command = std::process::Command::new(program);
    if let Some(path) = path {
        let old = std::env::var("PATH").unwrap_or_default();
        command.env("PATH", format!("{path}:{old}"));
    }
    let mut child = command
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    child
        .stdin
        .as_mut()?
        .write_all(format!("{private}\n").as_bytes())
        .ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn valid_wireguard_set(protocol: &str, private_key: &str, peer_key: &str) -> InboundSet {
    InboundSet {
        node_id: sheed_id::Id::from(7u128),
        epoch: 1,
        generation: 1,
        inbounds: vec![InboundSpec {
            id: "01WG0000000000000000000000".into(),
            name: "wg-main".into(),
            protocol: protocol.into(),
            enabled: true,
            settings: json!({
                "interface": {
                    "private_key": private_key,
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            })
            .to_string(),
            users: vec![sheed_control::InboundUser {
                subscription_id: 1,
                enabled: true,
                credentials: json!({
                    "public_key": peer_key,
                    "allowed_ips": "10.66.0.2/32"
                })
                .to_string(),
            }],
        }],
    }
}

#[test]
fn outbound_config_is_accepted_by_wg_quick() {
    let Ok(quick) = std::env::var("SHEED_TEST_WG_QUICK") else {
        return;
    };
    let Some(private) = generate_key("wg", None) else {
        return;
    };
    let Some(peer) = public_key("wg", &private, None) else {
        return;
    };
    let dir = tempdir().unwrap();
    let path = dir.path().join("sheedwg0.conf");
    let settings = OutboundTunnelSettings {
        device: "sheedwg0".into(),
        private_key: private,
        address: "10.30.0.2/32".into(),
        peers: vec![OutboundTunnelPeer {
            public_key: peer,
            endpoint: "vpn.example.com:51820".into(),
            allowed_ips: "0.0.0.0/0".into(),
            ..OutboundTunnelPeer::default()
        }],
        ..OutboundTunnelSettings::default()
    };
    let config = render_outbound_tunnel_config("wg-out", &settings, false).unwrap();
    fs::write(&path, config).unwrap();
    let output = std::process::Command::new(quick)
        .args(["strip", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn wireguard_accepts_generated_config_when_tools_are_available() {
    let Ok(quick) = std::env::var("SHEED_TEST_WG_QUICK") else {
        return;
    };
    let Some(private) = generate_key("wg", None) else {
        return;
    };
    let Some(peer) = public_key("wg", &private, None) else {
        return;
    };
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
    projection
        .apply_inbounds(&valid_wireguard_set("wireguard", &private, &peer))
        .unwrap();
    let output = std::process::Command::new(quick)
        .args([
            "strip",
            dir.path().join("state/wireguard.conf").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wg-quick rejected generated config: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn amneziawg_accepts_generated_config_when_tools_are_available() {
    let Ok(quick) = std::env::var("SHEED_TEST_AWG_QUICK") else {
        return;
    };
    let Some(bin_dir) = std::path::Path::new(&quick).parent() else {
        return;
    };
    let bin_dir = bin_dir.to_str().unwrap();
    let Some(private) = generate_key("awg", Some(bin_dir)) else {
        return;
    };
    let Some(peer) = public_key("awg", &private, Some(bin_dir)) else {
        return;
    };
    let dir = tempdir().unwrap();
    let mut projection = amneziawg_projection(dir.path(), sheed_id::Id::from(7u128));
    projection
        .apply_inbounds(&valid_wireguard_set("amneziawg", &private, &peer))
        .unwrap();
    let output = std::process::Command::new(&quick)
        .env(
            "PATH",
            format!("{bin_dir}:{}", std::env::var("PATH").unwrap_or_default()),
        )
        .args([
            "strip",
            dir.path().join("state/amneziawg.conf").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "awg-quick rejected generated config: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn openssl(args: &[&str]) -> bool {
    std::process::Command::new("openssl")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[test]
fn openvpn_accepts_generated_config_when_binary_is_available() {
    let Ok(binary) = std::env::var("SHEED_TEST_OPENVPN") else {
        return;
    };
    let dir = tempdir().unwrap();
    let ca_key = dir.path().join("ca.key");
    let ca = dir.path().join("ca.crt");
    let server_key = dir.path().join("server.key");
    let server_csr = dir.path().join("server.csr");
    let server_cert = dir.path().join("server.crt");
    if !openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca.to_str().unwrap(),
        "-subj",
        "/CN=sheed-test-ca",
        "-days",
        "1",
    ]) {
        return;
    }
    if !openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        server_key.to_str().unwrap(),
        "-out",
        server_csr.to_str().unwrap(),
        "-subj",
        "/CN=sheed-test-server",
    ]) {
        return;
    }
    if !openssl(&[
        "x509",
        "-req",
        "-in",
        server_csr.to_str().unwrap(),
        "-CA",
        ca.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        server_cert.to_str().unwrap(),
        "-days",
        "1",
    ]) {
        return;
    }

    let mut projection = openvpn_projection(dir.path(), sheed_id::Id::from(7u128));
    let mut set = openvpn_set();
    set.inbounds[0].settings = json!({
        "port": 11941,
        "proto": "udp",
        "dev": "tun99",
        "server": "10.8.0.0 255.255.255.0",
        "ca": ca.display().to_string(),
        "cert": server_cert.display().to_string(),
        "key": server_key.display().to_string()
    })
    .to_string();
    projection.apply_inbounds(&set).unwrap();

    let helper = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("sheed-openvpn-auth");
    if !helper.exists() {
        std::fs::copy("/bin/true", &helper).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    let log_path = dir.path().join("openvpn.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = std::process::Command::new(&binary)
        .args([
            "--config",
            dir.path().join("state/openvpn.conf").to_str().unwrap(),
            "--dev",
            "null",
            "--ifconfig-noexec",
            "--route-noexec",
            "--verb",
            "1",
        ])
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    if let Some(status) = child.try_wait().unwrap() {
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        panic!("openvpn rejected generated config ({status}): {log}");
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn invalid_wireguard_credentials_are_rejected() {
    let dir = tempdir().unwrap();
    let mut projection = projection_with_id(dir.path(), sheed_id::Id::from(7u128));
    let mut set = inbound_set(1);
    set.inbounds[0].users[0].credentials = "{}".into();
    let error = projection.apply_inbounds(&set).unwrap_err();
    assert!(error.to_string().contains("credentials"));
}

#[test]
fn proxy_session_marks_derive_from_the_subscription_route() {
    let route = sheed_control::PolicyRoute {
        subscription_id: 1,
        fwmark: 1_000_000,
        inbound_id: Some("proxy-1".into()),
        outbound_id: "direct".into(),
        blackhole: false,
    };
    let group = sheed_control::ListenerGroup {
        inbound_id: "proxy-1".into(),
        outbound_id: "direct".into(),
        port: 1080,
        address: String::new(),
        fwmark: 10_000_000 + 1080,
    };
    assert_eq!(
        crate::proxy::proxy_session_mark(&route, &group),
        u32::try_from(crate::kernel::proxy_mark(1_000_000).unwrap()).unwrap()
    );
    let mut unmarked = route;
    unmarked.fwmark = 0;
    assert_eq!(
        crate::proxy::proxy_session_mark(&unmarked, &group),
        u32::try_from(group.fwmark).unwrap()
    );
}
