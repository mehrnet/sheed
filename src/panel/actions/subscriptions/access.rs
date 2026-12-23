use super::*;

pub(crate) async fn redeem(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let token = input.get_str("token")?;
    let subscription_token = input
        .get_optional_string("subscription_token")?
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(token) = subscription_token.as_deref() {
        crate::subscription_token::validate(token).map_err(ActionError::bad_request)?;
    }
    let target = match &subscription_token {
        Some(subscription_token) => {
            let id = state
                .store
                .subscription_id_for_token(subscription_token)
                .await
                .map_err(store_error)?
                .ok_or_else(|| ActionError::not_found("unknown subscription token"))?;
            RedeemTarget::TopUp(id)
        }
        None => RedeemTarget::BootstrapFor(principal.user_id),
    };
    let result = state
        .store
        .redeem(&state.key, token, target, now)
        .await
        .map_err(|error| match error {
            StoreError::Billing(error) => action_billing_error(error),
            other => store_error(other),
        })?;
    let outcome = match result.outcome {
        RedeemOutcome::Bootstrapped => "bootstrapped",
        RedeemOutcome::ToppedUp => "topped_up",
        RedeemOutcome::AlreadyRedeemed => "already_redeemed",
    };
    if !matches!(result.outcome, RedeemOutcome::AlreadyRedeemed) {
        let access = state
            .store
            .subscription_access(result.subscription_id)
            .await
            .map_err(store_error)?;
        if let Some(access_group_id) = access.access_group_id.as_deref() {
            provision_group_credentials(
                state,
                result.subscription_id,
                access_group_id,
                &access.inbound_ids,
                now,
            )
            .await?;
            if access.routes.is_empty()
                && let Some(outbound_id) = access.outbound_ids.first()
            {
                state
                    .store
                    .set_subscription_route(result.subscription_id, None, outbound_id, now)
                    .await
                    .map_err(store_error)?;
            }
        }
    }
    let access_group_id = state
        .store
        .subscription_access_group(result.subscription_id)
        .await
        .map_err(store_error)?;
    let subscription_token = state
        .store
        .subscription_token(result.subscription_id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "outcome": outcome,
        "subscription_id": result.subscription_id,
        "access_group_id": access_group_id,
        "subscription_url": subscription_token
            .as_deref()
            .map(|token| subscription_url(state, token))
            .unwrap_or_default(),
        "control_version": result.control_version,
        "summary": subscription_json(&result.subscription, result.control_version),
    }))
}
pub(crate) async fn get_subscription_access(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    ensure_subscription(state, id).await?;
    let access = state
        .store
        .subscription_access(id)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}
pub(crate) async fn list_subscription_devices(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    ensure_subscription(state, id).await?;
    let devices = state
        .store
        .list_subscription_devices(id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "subscription_id": id,
        "devices": devices.iter().map(|device| json!({
            "subscription_id": device.subscription_id,
            "hwid": device.hwid,
            "device_os": device.device_os,
            "ver_os": device.ver_os,
            "device_model": device.device_model,
            "user_agent": device.user_agent,
            "first_seen_at": device.first_seen_at,
            "last_seen_at": device.last_seen_at,
        })).collect::<Vec<_>>(),
    }))
}
/// Rotate the public bearer token for one subscription.
pub(crate) async fn rotate_token(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = input.get_u64("subscription_id")?;
    ensure_subscription(state, subscription_id).await?;
    let token = format!("{}{}", crate::id::new(), crate::id::new());
    let updated = state
        .store
        .rotate_subscription_token(subscription_id, &token, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {subscription_id} does not exist")))?;
    let _ = updated;
    notify_subscription(
        state,
        subscription_id,
        "subscription.url_rotated",
        "info",
        format!("User #{subscription_id} rotated its subscription URL"),
        None,
        json!({ "subscription_id": subscription_id }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": subscription_id,
        "subscription_url": subscription_url(state, &token),
    }))
}

/// Apply one provisioning template to a subscription.
pub(crate) async fn apply_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = input.get_u64("subscription_id")?;
    ensure_subscription(state, subscription_id).await?;
    let template_id = input.get_str("template_id")?.to_owned();
    apply_template_for_subscription(state, subscription_id, &template_id, now).await
}

/// Replace a subscription's Access Group and reconcile credentials and routes.
pub(crate) async fn set_access_group(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = input.get_u64("subscription_id")?;
    ensure_subscription(state, subscription_id).await?;
    let access_group_id = input.get_str("access_group_id")?.to_owned();
    let group = state
        .store
        .list_access_groups()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|group| group.access_group_id == access_group_id)
        .ok_or_else(|| ActionError::not_found("access group not found"))?;
    if !group.enabled {
        return Err(ActionError::bad_request("access group is disabled"));
    }
    let token = format!("{}{}", crate::id::new(), crate::id::new());
    let access = state
        .store
        .set_subscription_access_group(subscription_id, &access_group_id, Some(&token), now)
        .await
        .map_err(store_error)?;
    provision_group_credentials(
        state,
        subscription_id,
        &access_group_id,
        &access.inbound_ids,
        now,
    )
    .await?;
    if access.routes.is_empty()
        && let Some(outbound_id) = access.outbound_ids.first()
    {
        state
            .store
            .set_subscription_route(subscription_id, None, outbound_id, now)
            .await
            .map_err(store_error)?;
    }
    let access = state
        .store
        .subscription_access(subscription_id)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}

pub(crate) async fn clear_subscription_route(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    ensure_subscription(state, id).await?;
    let inbound_id = input.get_optional_string("inbound_id")?;
    let access = state
        .store
        .delete_subscription_route(id, inbound_id.as_deref(), now)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}
pub(crate) async fn set_subscription_route(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    ensure_subscription(state, id).await?;
    let outbound_id = input.get_str("outbound_id")?.to_owned();
    let inbound_id = input.get_optional_string("inbound_id")?;
    let access = state
        .store
        .subscription_access(id)
        .await
        .map_err(store_error)?;
    if !access.outbound_ids.iter().any(|id| id == &outbound_id) {
        return Err(ActionError::bad_request(
            "outbound is not allowed for this user",
        ));
    }
    if let Some(inbound_id) = &inbound_id
        && !access.inbound_ids.iter().any(|id| id == inbound_id)
    {
        return Err(ActionError::bad_request(
            "inbound is not allowed for this user",
        ));
    }
    let access = state
        .store
        .set_subscription_route(id, inbound_id.as_deref(), &outbound_id, now)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}
