use super::*;

fn action() -> ActionSpec {
    ActionSpec::new(
        "subscription.adjust",
        "Adjust allowance",
        "Adds an allowance to a subscription.",
        "subscriptions",
        vec!["subscriptions.write".into()],
        vec![
            Field::new("subscription_id", "Subscription", FieldKind::Integer).required(),
            Field::new("amount", "Amount", FieldKind::Integer)
                .required()
                .min(1),
            Field::new("note", "Note", FieldKind::String),
            Field::new("mode", "Mode", FieldKind::Select)
                .choices([("manual", "Manual"), ("adjustment", "Adjustment")])
                .default_value("manual"),
            Field::new("tags", "Tags", FieldKind::MultiSelect)
                .choices([("alpha", "Alpha"), ("beta", "Beta")]),
        ],
    )
}

#[test]
fn validates_and_applies_defaults() {
    let input = serde_json::json!({"subscription_id": 7, "amount": 500, "tags": ["alpha", "beta"]});
    let normalized = action().validate_input(&input).unwrap();
    assert_eq!(normalized["subscription_id"], 7);
    assert_eq!(normalized["mode"], "manual");
    assert_eq!(normalized["tags"], serde_json::json!(["alpha", "beta"]));
    assert!(!normalized.contains_key("note"));
}

#[test]
fn rejects_missing_unknown_and_invalid_fields() {
    let action = action();
    assert!(
        action
            .validate_input(&serde_json::json!({"amount": 1}))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({
                "subscription_id": 1,
                "amount": 1,
                "bogus": true
            }))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({"subscription_id": 1, "amount": 0}))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({
                "subscription_id": 1,
                "amount": 1,
                "mode": "automatic"
            }))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({
                "subscription_id": 1,
                "amount": 1,
                "tags": "alpha"
            }))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({
                "subscription_id": 1,
                "amount": 1,
                "tags": ["alpha", "gamma"]
            }))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({
                "subscription_id": 1,
                "amount": 1,
                "tags": ["alpha", 7]
            }))
            .is_err()
    );
    assert!(
        action
            .validate_input(&serde_json::json!({
                "subscription_id": "one",
                "amount": 1
            }))
            .is_err()
    );
}

#[test]
fn principal_permissions_and_action_filtering() {
    let owner = Principal {
        user_id: 1,
        username: "root".into(),
        role: "owner".into(),
        permissions: vec!["*".into()],
        own_permissions: Vec::new(),
    };
    let admin = Principal {
        user_id: 2,
        username: "ops".into(),
        role: "admin".into(),
        permissions: vec!["subscriptions.read".into()],
        own_permissions: Vec::new(),
    };
    let action = action();
    assert!(action.can(&owner));
    assert!(!action.can(&admin));
    assert!(owner.is_owner());
    assert!(admin.can("subscriptions.read"));
    assert!(!admin.can("subscriptions.write"));
}

#[test]
fn null_is_treated_as_absent() {
    let input = serde_json::json!({
        "subscription_id": 7,
        "amount": 500,
        "note": null
    });
    let normalized = action().validate_input(&input).unwrap();
    assert!(!normalized.contains_key("note"));
}
