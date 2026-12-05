//! Authorization invariants for the action registry.

use std::collections::BTreeSet;

use sheed_master::{actions, policy};

#[test]
fn every_declared_permission_exists_and_is_used() {
    let scopes = actions::permission_scopes()
        .into_iter()
        .map(|scope| scope.id)
        .collect::<BTreeSet<_>>();
    let specs = actions::specs();
    let used = specs
        .iter()
        .flat_map(|spec| spec.permissions.iter().map(String::as_str))
        .collect::<BTreeSet<_>>();

    for permission in &used {
        assert!(
            scopes.contains(*permission),
            "action permission `{permission}` is missing from the permission catalog"
        );
    }
    for scope in &scopes {
        assert!(
            used.contains(*scope),
            "permission scope `{scope}` is not required by any action"
        );
    }
    for scope in actions::ownable_permission_scopes() {
        assert!(
            scope.id.starts_with("subscriptions."),
            "ownable scope `{}` must be a subscription scope",
            scope.id
        );
    }
}

#[test]
fn every_action_has_capability_or_self_service_exception() {
    const SELF_SERVICE: &[&str] = &[
        "account.password.change",
        "account.settings.get",
        "notifications.list",
        "notifications.read",
        "notifications.ack",
        "notifications.read_all",
    ];
    for spec in actions::specs() {
        if SELF_SERVICE.contains(&spec.id.as_str()) {
            continue;
        }
        assert!(
            !spec.permissions.is_empty(),
            "action `{}` has no permission scope",
            spec.id
        );
    }
}

#[test]
fn subscription_actions_have_known_authorization_targets() {
    const NO_TARGET_REQUIRED: &[&str] = &[
        "subscriptions.list",
        "subscriptions.create",
        "subscriptions.batch_create",
    ];

    for spec in actions::specs() {
        let targets = policy::target_field_names(&spec.id);
        for target in &targets {
            assert!(
                policy::SUBSCRIPTION_TARGET_FIELDS.contains(target),
                "policy target `{target}` for `{}` is not a recognized subscription field",
                spec.id
            );
        }
        if !spec.id.starts_with("subscriptions.") || NO_TARGET_REQUIRED.contains(&spec.id.as_str())
        {
            continue;
        }
        assert!(
            targets
                .iter()
                .any(|target| spec.fields.iter().any(|field| field.name == *target)),
            "subscription action `{}` has no target field recognized by the central policy; \
             add one of {:?} or update `policy::target_fields`",
            spec.id,
            policy::SUBSCRIPTION_TARGET_FIELDS
        );
        assert!(
            spec.permissions
                .iter()
                .any(|permission| permission == "subscriptions.read"
                    || permission == "subscriptions.write"),
            "subscription action `{}` must require a subscription scope",
            spec.id
        );
    }
}

#[test]
fn only_subscription_data_scopes_are_ownable() {
    for scope in actions::ownable_permission_scopes() {
        assert!(
            matches!(scope.id, "subscriptions.read" | "subscriptions.write"),
            "ownable scope `{}` must be a subscription data scope",
            scope.id
        );
    }
}
