use super::*;

pub(crate) async fn list_subscriptions(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(25) as usize;
    let query = input
        .get("query")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty());
    let cursor = input
        .get("cursor")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| ActionError::bad_request("`cursor` is not a valid user cursor"))
        })
        .transpose()?;
    let managed_by = if principal.can_all("subscriptions.read") {
        None
    } else {
        Some(principal.user_id)
    };
    let page = state
        .store
        .list_subscriptions_page_scoped(query, cursor, limit, managed_by)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "subscriptions": page.items.into_iter().map(|item| json!({
            "subscription_id": item.id,
            "user_id": item.user_id,
            "name": item.name,
            "billing_mode": item.billing_mode.as_str(),
            "control_version": item.control_version,
            "access_group_id": item.access_group_id,
            "active_quota_id": item.active_quota_id,
            "remaining_bytes": item.remaining_bytes,
            "overage_bytes": item.overage_bytes,
            "net_remaining_bytes": item.net_remaining_bytes,
            "quotas": item.quotas,
            "last_event_at": item.last_event_at,
            "last_usage_at": item.last_usage_at,
        })).collect::<Vec<_>>(),
        "next_cursor": page.next_cursor.map(|cursor| cursor.to_string()),
        "total": page.total,
        "query": query,
    }))
}
pub(crate) async fn list_channels(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let user_id = snapshot
        .user_id_for_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let channels = snapshot
        .channel_summaries_for_user(user_id)
        .await
        .map_err(store_error)?;
    let mut entitlements = snapshot
        .subscription_entitlements()
        .await
        .map_err(store_error)?;
    let all_data = principal.can_all("subscriptions.read");
    let mut entries = Vec::with_capacity(channels.len());
    let mut canonical_url = String::new();
    for channel in channels {
        if !all_data
            && snapshot
                .subscription_manager(channel.id)
                .await
                .map_err(store_error)?
                != Some(Some(principal.user_id))
        {
            continue;
        }
        let access = entitlements.remove(&channel.id).ok_or_else(|| {
            ActionError::internal(format!("subscription {} access is missing", channel.id))
        })?;
        let token = snapshot
            .subscription_token(channel.id)
            .await
            .map_err(store_error)?;
        let channel_url = token
            .as_deref()
            .map(|token| subscription_url(state, token))
            .unwrap_or_default();
        if canonical_url.is_empty() && !channel_url.is_empty() {
            canonical_url = channel_url.clone();
        }
        entries.push(json!({
            "subscription_id": channel.id,
            "name": channel.name,
            "billing_mode": channel.billing_mode.as_str(),
            "access_group_id": channel.access_group_id,
            "inbound_ids": access.inbound_ids,
            "outbound_ids": access.outbound_ids,
            "quotas": channel.quotas,
            "active_quota_id": channel.active_quota_id,
            "remaining_bytes": channel.remaining_bytes,
            "overage_bytes": channel.overage_bytes,
            "net_remaining_bytes": channel.net_remaining_bytes,
            "subscription_url": channel_url,
        }));
    }
    snapshot.finish().await.map_err(store_error)?;
    Ok(json!({
        "user_id": user_id,
        "subscription_id": id,
        "canonical_url": canonical_url,
        "channels": entries,
    }))
}
pub(crate) async fn get_subscription(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let persisted = snapshot
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let assignments = snapshot.nodes_for(id).await.map_err(store_error)?;
    let name = snapshot.subscription_name(id).await.map_err(store_error)?;
    let billing_mode = snapshot
        .subscription_billing_mode(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let user_id = snapshot
        .user_id_for_subscription(id)
        .await
        .map_err(store_error)?
        .unwrap_or(id);
    let mut entitlements = snapshot
        .subscription_entitlements()
        .await
        .map_err(store_error)?;
    let access = entitlements
        .remove(&id)
        .ok_or_else(|| ActionError::internal(format!("subscription {id} access is missing")))?;
    let token = snapshot.subscription_token(id).await.map_err(store_error)?;
    let overage = snapshot.quota_overage(id).await.map_err(store_error)?;
    let observed = snapshot
        .subscription_observations(
            id,
            crate::panel::observations::retention_cutoff(now),
            crate::panel::observations::MAX_USAGE_WINDOWS,
            crate::panel::observations::MAX_IP_WINDOWS,
        )
        .await
        .map_err(store_error)?;
    let observations = crate::panel::observations::summary_json(&observed, now, true);
    snapshot.finish().await.map_err(store_error)?;
    let (snapshot_value, overage_bytes) =
        overage::snapshot_with_overage(&overage, persisted.subscription.snapshot())?;
    let mut summary = subscription_json(
        &persisted.subscription,
        persisted.control_version,
        billing_mode,
    );
    summary["access_group_id"] = json!(access.access_group_id);
    summary["overage_bytes"] = json!(overage_bytes);
    summary["net_remaining_bytes"] = match persisted.subscription.estimated_remaining_bytes() {
        Some(remaining) => {
            let net = i128::from(remaining) - i128::from(overage_bytes);
            json!(net.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
        }
        None => Value::Null,
    };
    Ok(json!({
        "subscription_id": id,
        "user_id": user_id,
        "name": name,
        "billing_mode": billing_mode.as_str(),
        "control_version": persisted.control_version,
        "snapshot": snapshot_value,
        "summary": summary,
        "access_group_id": access.access_group_id,
        "subscription_url": token.as_deref().map(|token| subscription_url(state, token)).unwrap_or_default(),
        "inbound_ids": access.inbound_ids,
        "outbound_ids": access.outbound_ids,
        "assignments": assignments.iter().map(|node| node.to_string()).collect::<Vec<_>>(),
        "observations": observations,
    }))
}
pub(crate) async fn create(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get_optional_string("name")?;
    let billing_mode = optional_billing_mode(input)?;
    let template_id = input.get_optional_string("template_id")?;
    if let Some(template_id) = &template_id {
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
    }
    let starter = match input.get("bytes") {
        None | Some(Value::Null) => false,
        Some(_) => true,
    };
    let starter = starter && template_id.is_none();
    if !starter
        && template_id.is_none()
        && input.get("expires_at").and_then(Value::as_u64).unwrap_or(0) > 0
    {
        return Err(ActionError::bad_request(
            "`bytes` is required when `expires_at` is set",
        ));
    }

    let mut quota_input = input.clone();
    quota_input
        .entry("priority".to_owned())
        .or_insert_with(|| json!(10));

    let id = state
        .store
        .next_subscription_id()
        .await
        .map_err(store_error)?;
    let mut subscription = Subscription::new(id);
    let starter_quota_id = if starter {
        Some(
            subscription
                .activate(data_quota(&quota_input)?, now)
                .map_err(billing_action_error)?,
        )
    } else {
        None
    };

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
    let token = template_id
        .as_ref()
        .map(|_| format!("{}{}", crate::id::new(), crate::id::new()));
    let applied = state
        .store
        .create_subscription_with_template(
            &subscription,
            name.as_deref(),
            1,
            billing_mode,
            principal.user_id,
            1,
            template_id.as_deref(),
            token.as_deref(),
            now,
            Some(&generator),
        )
        .await
        .map_err(store_error)?;
    let access_group_id = applied
        .as_ref()
        .map(|applied| applied.access_group_id.clone());
    let quota_id = applied
        .as_ref()
        .and_then(|applied| applied.quota_id)
        .or(starter_quota_id);
    let subscription_url_value = applied
        .as_ref()
        .map(|applied| subscription_url(state, &applied.subscription_token));
    notify_subscription(
        state,
        id,
        "subscription.created",
        "info",
        format!("User #{id} created"),
        None,
        json!({
            "subscription_id": id,
            "name": name,
            "billing_mode": billing_mode.as_str(),
            "template_id": template_id,
            "access_group_id": access_group_id,
            "quota_id": quota_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "name": name,
        "billing_mode": billing_mode.as_str(),
        "template_id": template_id,
        "access_group_id": access_group_id,
        "subscription_url": subscription_url_value,
        "quota_id": quota_id,
        "created": true,
    }))
}
pub(crate) async fn create_empty(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    if id == 0 {
        return Err(ActionError::bad_request(
            "`subscription_id` must be positive",
        ));
    }
    let user_id = input.get("user_id").and_then(Value::as_u64).unwrap_or(id);
    let name = input.get_optional_string("name")?;
    let billing_mode = optional_billing_mode(input)?;
    let subscription = Subscription::new(id);
    state
        .store
        .insert_imported_subscription(
            &subscription,
            name.as_deref(),
            user_id,
            billing_mode,
            principal.user_id,
            1,
            now,
        )
        .await
        .map_err(|error| match error {
            StoreError::Conflict(_) => ActionError::conflict(format!("user {id} already exists")),
            other => store_error(other),
        })?;
    notify_subscription(
        state,
        id,
        "subscription.created",
        "info",
        format!("User #{id} created"),
        None,
        json!({
            "subscription_id": id,
            "user_id": user_id,
            "name": name,
            "billing_mode": billing_mode.as_str(),
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "user_id": user_id,
        "name": name,
        "billing_mode": billing_mode.as_str(),
        "created": true,
    }))
}
pub(crate) async fn set_subscription_user(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let user_id = input.get_u64("user_id")?;
    if !state
        .store
        .set_subscription_user(id, user_id)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found(format!("user {id} does not exist")));
    }
    Ok(json!({ "subscription_id": id, "user_id": user_id }))
}
