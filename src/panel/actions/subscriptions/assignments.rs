use super::*;

pub(crate) async fn batch_assign(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let node_id = input.get_id("node_id")?;
    ensure_assignable_node(state, node_id).await?;
    let applied = state
        .store
        .save_assignments(node_id, &ids)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "applied": applied,
        "node_id": node_id.to_string(),
        "subscription_ids": ids,
    }))
}
pub(crate) async fn batch_unassign(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let node_id = input.get_id("node_id")?;
    let removed = state
        .store
        .remove_assignments(node_id, &ids)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "removed": removed,
        "node_id": node_id.to_string(),
        "subscription_ids": ids,
    }))
}
#[allow(clippy::too_many_arguments)]

pub(crate) async fn assign(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let subscription_id = input.get_u64("subscription_id")?;
    ensure_assignable_node(state, node_id).await?;
    if state
        .store
        .load_subscription(subscription_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "user {subscription_id} does not exist"
        )));
    }
    state
        .store
        .save_assignment(node_id, subscription_id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "node_id": node_id,
        "subscription_id": subscription_id,
        "assigned": true,
    }))
}
pub(crate) async fn unassign(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let subscription_id = input.get_u64("subscription_id")?;
    let removed = state
        .store
        .remove_assignment(node_id, subscription_id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "node_id": node_id,
        "subscription_id": subscription_id,
        "unassigned": removed,
    }))
}
