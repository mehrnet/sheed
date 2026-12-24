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
    let template = state
        .store
        .list_provisioning_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|template| template.template_id == template_id)
        .ok_or_else(|| ActionError::not_found("provisioning template not found"))?;
    if !template.enabled {
        return Err(ActionError::bad_request(
            "provisioning template is disabled",
        ));
    }
    let group = state
        .store
        .list_access_groups()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|group| group.access_group_id == template.access_group_id)
        .ok_or_else(|| ActionError::not_found("access group not found"))?;
    if !group.enabled {
        return Err(ActionError::bad_request("access group is disabled"));
    }
    // Two ULIDs give roughly 260 bits of entropy for a first-issued URL token.
    let token = format!("{}{}", crate::id::new(), crate::id::new());
    let applied = state
        .store
        .apply_provisioning_template(subscription_id, template_id, &token, now)
        .await
        .map_err(store_error)?;
    provision_group_credentials(
        state,
        subscription_id,
        &applied.access_group_id,
        &applied.inbound_ids,
        now,
    )
    .await?;
    let access = state
        .store
        .subscription_access(subscription_id)
        .await
        .map_err(store_error)?;
    if access.routes.is_empty()
        && let Some(outbound_id) = applied.outbound_ids.first()
    {
        state
            .store
            .set_subscription_route(subscription_id, None, outbound_id, now)
            .await
            .map_err(store_error)?;
    }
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

pub(super) fn generate_group_credentials(
    state: &ApiState,
    subscription_id: u64,
    protocol: &str,
    settings: &Value,
    used: &[Value],
    existing_private: Option<&str>,
) -> Option<Value> {
    if protocol == "openvpn" {
        openvpn_credentials(state, subscription_id, settings, used)
    } else {
        crate::panel::provision::generate(protocol, settings, used, existing_private)
    }
}

async fn provision_group_credentials(
    state: &ApiState,
    subscription_id: u64,
    access_group_id: &str,
    inbound_ids: &[String],
    now: u64,
) -> Result<(), ActionError> {
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut wireguard_private = state
        .store
        .subscription_wireguard_private(subscription_id)
        .await
        .map_err(store_error)?;
    for inbound_id in inbound_ids {
        let Some(inbound) = inbounds.iter().find(|inbound| &inbound.id == inbound_id) else {
            continue;
        };
        if inbound
            .users
            .iter()
            .any(|user| user.subscription_id == subscription_id)
        {
            continue;
        }
        let used = state
            .store
            .inbound_user_credentials(inbound_id)
            .await
            .map_err(store_error)?;
        let generated = if inbound.protocol == "openvpn" {
            openvpn_credentials(state, subscription_id, &inbound.settings, &used)
        } else {
            crate::panel::provision::generate(
                &inbound.protocol,
                &inbound.settings,
                &used,
                wireguard_private.as_deref(),
            )
        };
        if let Some(credentials) = generated {
            if let Some(private) = credentials.get("private_key").and_then(Value::as_str) {
                wireguard_private = Some(private.to_owned());
            }
            state
                .store
                .ensure_inbound_user(
                    inbound_id,
                    subscription_id,
                    &credentials,
                    access_group_id,
                    now,
                )
                .await
                .map_err(store_error)?;
        }
    }
    Ok(())
}

pub(super) fn subscription_json(subscription: &Subscription, control_version: i64) -> Value {
    json!({
        "subscription_id": subscription.id(),
        "control_version": control_version,
        "active_quota_id": subscription.active().map(|quota| quota.id()),
        "remaining_bytes": subscription.estimated_remaining_bytes(),
        "quotas": subscription.quotas().len(),
        "last_event_at": subscription.last_event_at(),
    })
}
