//! Subscriptions action specs and handlers.

use super::*;

mod access;
mod accounts;
mod assignments;
mod quotas;
mod specs;
mod vouchers;

pub(super) use self::access::*;
pub(super) use self::accounts::*;
pub(super) use self::assignments::*;
pub(super) use self::quotas::*;
pub(super) use self::specs::*;
pub(super) use self::vouchers::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn notify_subscription(
    state: &ApiState,
    subscription_id: u64,
    kind: &str,
    severity: &str,
    title: String,
    body: Option<String>,
    context: Value,
    now: u64,
) {
    let notification = NotificationInput {
        scope: "subscription".into(),
        kind: kind.into(),
        severity: severity.into(),
        title,
        body,
        context: Some(context),
        source: Some("subscription".into()),
        source_id: Some(subscription_id.to_string()),
        subscription_id: Some(subscription_id),
        created_at: now,
    };
    let _ =
        crate::panel::notifications::create_subscription(&state.store, &state.events, notification)
            .await;
}
pub(super) fn batch_json(changed: &[PersistedSubscription]) -> Value {
    json!({
        "applied": changed.len(),
        "subscription_ids": changed.iter().map(|item| item.id).collect::<Vec<_>>(),
    })
}

pub(super) fn subscription_url(state: &ApiState, token: &str) -> String {
    crate::subscription_token::url(state.public_url.as_str(), token)
}
pub(super) fn subscription_access_json(
    state: &ApiState,
    access: crate::store::SubscriptionAccess,
) -> Value {
    let _ = state;
    json!({
        "subscription_id": access.subscription_id,
        "fwmark": access.fwmark,
        "access_group_id": access.access_group_id,
        "access_group_name": access.access_group_name,
        "inbound_ids": access.inbound_ids,
        "outbound_ids": access.outbound_ids,
        "routes": access.routes.into_iter().map(|route| json!({
            "inbound_id": route.inbound_id,
            "outbound_id": route.outbound_id,
            "fwmark": route.fwmark,
        })).collect::<Vec<_>>(),
    })
}

pub(super) async fn apply_template_for_subscription(
    state: &ApiState,
    subscription_id: u64,
    template_id: &str,
    now: u64,
) -> Result<Value, ActionError> {
    crate::id::validate_storage_ident(template_id)
        .map_err(|reason| ActionError::bad_request(format!("invalid template_id: {reason}")))?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let template = snapshot
        .provisioning_template(template_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("provisioning template not found"))?;
    if !template.enabled {
        return Err(ActionError::bad_request(
            "provisioning template is disabled",
        ));
    }
    match snapshot
        .access_group_enabled(&template.access_group_id)
        .await
        .map_err(store_error)?
    {
        None => return Err(ActionError::not_found("access group not found")),
        Some(false) => return Err(ActionError::bad_request("access group is disabled")),
        Some(true) => {}
    }
    snapshot.finish().await.map_err(store_error)?;
    // Two ULIDs give roughly 260 bits of entropy for a first-issued URL token.
    let token = format!("{}{}", crate::id::new(), crate::id::new());
    let generator = |subscription_id: u64,
                     protocol: &str,
                     settings: &Value,
                     used: &[Value],
                     existing_private: Option<&str>| {
        generate_group_credentials(
            state,
            subscription_id,
            protocol,
            settings,
            used,
            existing_private,
        )
    };
    let applied = state
        .store
        .apply_provisioning_template_with_generator(
            subscription_id,
            template_id,
            &token,
            now,
            Some(&generator),
        )
        .await
        .map_err(store_error)?;
    notify_subscription(
        state,
        subscription_id,
        "subscription.template_applied",
        "info",
        format!("User #{subscription_id} applied template {}", template.name),
        Some(format!("Access group {}", applied.access_group_id)),
        json!({
            "subscription_id": subscription_id,
            "template_id": template_id,
            "access_group_id": applied.access_group_id,
            "quota_id": applied.quota_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": subscription_id,
        "template_id": template_id,
        "access_group_id": applied.access_group_id,
        "quota_id": applied.quota_id,
        "control_version": applied.control_version,
        "inbound_ids": applied.inbound_ids,
        "outbound_ids": applied.outbound_ids,
        "subscription_url": subscription_url(state, &applied.subscription_token),
    }))
}

pub(crate) fn generate_group_credentials(
    state: &ApiState,
    subscription_id: u64,
    protocol: &str,
    settings: &Value,
    used: &[Value],
    existing_private: Option<&str>,
) -> crate::store::CredentialOutcome {
    if protocol == "openvpn" {
        openvpn_credentials(state, subscription_id, settings, used)
    } else {
        crate::panel::provision::generate_outcome(protocol, settings, used, existing_private)
    }
}

pub(super) fn subscription_json(
    subscription: &Subscription,
    control_version: i64,
    billing_mode: BillingMode,
) -> Value {
    json!({
        "subscription_id": subscription.id(),
        "billing_mode": billing_mode.as_str(),
        "control_version": control_version,
        "active_quota_id": subscription.active().map(|quota| quota.id()),
        "remaining_bytes": subscription.estimated_remaining_bytes(),
        "quotas": subscription.quotas().len(),
        "last_event_at": subscription.last_event_at(),
    })
}
