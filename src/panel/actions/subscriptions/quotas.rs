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
        "summary": subscription_json(
            &persisted.subscription,
            persisted.control_version,
            BillingMode::Stacked,
        ),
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

pub(crate) async fn set_billing_mode(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let mode = required_billing_mode(input)?;
    let persisted = state
        .store
        .set_billing_mode(id, mode, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    notify_subscription(
        state,
        id,
        "subscription.billing_mode_changed",
        "info",
        format!("User #{id} billing mode set to {}", mode.as_str()),
        None,
        json!({
            "subscription_id": id,
            "billing_mode": mode.as_str(),
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "billing_mode": mode.as_str(),
        "control_version": persisted.control_version,
        "summary": subscription_json(&persisted.subscription, persisted.control_version, mode),
    }))
}

fn optional_quota_change(
    input: &Map<String, Value>,
    name: &str,
) -> Result<Option<Option<u64>>, ActionError> {
    match input.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => {
            let raw = input.get_u64(name)?;
            Ok(Some((raw > 0).then_some(raw)))
        }
    }
}

pub(crate) async fn update_quota(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let bytes = optional_quota_change(input, "bytes")?;
    let expires_at = optional_quota_change(input, "expires_at")?;
    if bytes.is_none() && expires_at.is_none() {
        return Err(ActionError::bad_request(
            "provide `bytes` or `expires_at` to update quota #0",
        ));
    }
    let persisted = state
        .store
        .set_fixed_quota(id, bytes, expires_at, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    notify_subscription(
        state,
        id,
        "subscription.quota_updated",
        "info",
        format!("User #{id} quota #0 updated"),
        None,
        json!({
            "subscription_id": id,
            "quota_id": 0,
            "bytes": persisted.subscription.quota(0).and_then(|q| q.terms().bytes),
            "expires_at": persisted.subscription.quota(0).and_then(|q| q.terms().expires_at),
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "quota_id": 0,
        "billing_mode": BillingMode::Fixed.as_str(),
        "control_version": persisted.control_version,
        "summary": subscription_json(
            &persisted.subscription,
            persisted.control_version,
            BillingMode::Fixed,
        ),
    }))
}
