use super::*;

pub(crate) async fn activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
    quota: Quota,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let persisted = state
        .store
        .activate(id, quota, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let quota_id = persisted
        .subscription
        .quotas()
        .last()
        .map(|quota| quota.id());
    notify_subscription(
        state,
        id,
        "subscription.quota_activated",
        "info",
        format!("User #{id} quota activated"),
        quota_id.map(|quota_id| format!("Quota #{quota_id} activated")),
        json!({
            "subscription_id": id,
            "quota_id": quota_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "quota_id": quota_id,
        "control_version": persisted.control_version,
        "summary": subscription_json(&persisted.subscription, persisted.control_version),
    }))
}
pub(crate) async fn batch_activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
    quota: Quota,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let changed = state
        .store
        .batch_activate(&ids, quota, now)
        .await
        .map_err(store_error)?;
    Ok(batch_json(&changed))
}
pub(crate) async fn batch_set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let devices = u32::try_from(input.get_u64("devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let changed = state
        .store
        .batch_set_active_devices(&ids, devices, now)
        .await
        .map_err(store_error)?;
    Ok(batch_json(&changed))
}

pub(crate) async fn burn_quota(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let quota_id = input.get_u64("quota_id")?;
    let persisted = state
        .store
        .burn_quota(id, quota_id, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| {
            ActionError::conflict(format!(
                "quota {quota_id} on user {id} is not burnable or is already spent"
            ))
        })?;
    Ok(json!({
        "subscription_id": id,
        "quota_id": quota_id,
        "burned": true,
        "control_version": persisted.control_version,
    }))
}
pub(crate) async fn void_quota(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let quota_id = input.get_u64("quota_id")?;
    let persisted = state
        .store
        .void_quota(id, quota_id, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| {
            ActionError::conflict(format!("quota {quota_id} on user {id} is already spent"))
        })?;
    Ok(json!({
        "subscription_id": id,
        "quota_id": quota_id,
        "voided": true,
        "control_version": persisted.control_version,
    }))
}
pub(crate) async fn set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let devices = u32::try_from(input.get_u64("devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let previous = state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let previous_devices = previous.subscription.active_devices();
    let persisted = state
        .store
        .set_active_devices(id, devices, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    Ok(json!({
        "subscription_id": id,
        "devices": devices,
        "previous_devices": previous_devices,
        "control_version": persisted.control_version,
    }))
}
