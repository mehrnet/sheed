use super::*;

#[test]
fn validates_template_settings() {
    assert!(validate_settings(&json!({})).is_ok());
    assert!(
        validate_settings(&json!({ "subscription_xray_template": { "outbounds": [] } })).is_ok()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_template": "{\"outbounds\":[]}"
        }))
        .is_ok()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_template": "not json"
        }))
        .is_err()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_template": []
        }))
        .is_err()
    );
    assert!(
        validate_settings(&json!({
            "subscription_xray_inject_outbound": "yes"
        }))
        .is_err()
    );
}

#[test]
fn substitutes_exact_and_embedded_placeholders() {
    let variables = BTreeMap::from([
        ("address".to_owned(), json!("vpn.example")),
        ("port".to_owned(), json!(443)),
        ("remark".to_owned(), json!("Germany")),
    ]);
    let template = json!({
        "address": "{{address}}",
        "port": "{{port}}",
        "remark": "node {{remark}}",
        "keep": "{{unknown}}"
    });
    let rendered = substitute(template, &variables);
    assert_eq!(rendered["address"], "vpn.example");
    assert_eq!(rendered["port"], 443);
    assert_eq!(rendered["remark"], "node Germany");
    assert_eq!(rendered["keep"], "{{unknown}}");
}

#[test]
fn custom_templates_replace_the_proxy_placeholder() {
    let inbound = InboundRecord {
        id: "inbound".into(),
        name: "Custom".into(),
        protocol: "shadowsocks".into(),
        settings: json!({
            "subscription_xray_template": {
                "inbounds": [],
                "outbounds": [
                    { "tag": "proxy" },
                    { "tag": "direct", "protocol": "freedom" }
                ]
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec!["node".into()],
        users: vec![],
        created_at: 0,
        updated_at: 0,
    };
    let variables = BTreeMap::from([("remark".to_owned(), json!("Custom"))]);
    let generated = json!({ "tag": "proxy", "protocol": "shadowsocks" });
    let config = render_template(
        &inbound,
        inbound.settings["subscription_xray_template"].clone(),
        &variables,
        Some(generated),
        "Custom",
    )
    .unwrap();
    assert_eq!(config["remarks"], "Custom");
    assert_eq!(config["outbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(config["outbounds"][1]["tag"], "direct");
}

#[test]
fn templates_can_disable_outbound_injection() {
    let inbound = InboundRecord {
        id: "inbound".into(),
        name: "Custom".into(),
        protocol: "custom".into(),
        settings: json!({
            "subscription_xray_inject_outbound": false,
            "subscription_xray_template": {
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "shadowsocks",
                    "settings": { "servers": [{ "address": "{{address}}" }] }
                }]
            }
        }),
        enabled: true,
        generation: 1,
        nodes: vec![],
        users: vec![],
        created_at: 0,
        updated_at: 0,
    };
    let variables = BTreeMap::from([("address".to_owned(), json!("vpn.example"))]);
    let generated = json!({ "tag": "proxy", "protocol": "shadowsocks" });
    let config = render_template(
        &inbound,
        inbound.settings["subscription_xray_template"].clone(),
        &variables,
        Some(generated),
        "Custom",
    )
    .unwrap();
    assert_eq!(
        config["outbounds"][0]["settings"]["servers"][0]["address"],
        "vpn.example"
    );
}
