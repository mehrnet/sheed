use super::*;

pub async fn preview(
    state: &ApiState,
    action_id: &str,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    match action_id {
        "subscriptions.activate_quota" => preview_activate(state, input, now).await,
        "subscriptions.burn_quota" => preview_burn(state, input, false).await,
        "subscriptions.void_quota" => preview_burn(state, input, true).await,
        "subscriptions.set_devices" => preview_set_devices(state, input, now).await,
        "subscriptions.assign" => preview_assign(state, input, true).await,
        "subscriptions.unassign" => preview_assign(state, input, false).await,
        "subscriptions.set_assignments" => preview_set_assignments(state, input).await,
        "vouchers.redeem" => preview_redeem(state, input, now).await,
        "nodes.provision" => preview_node_provision(state, input).await,
        "nodes.revoke" => preview_node_revoke(state, input).await,
        "nodes.sync" => preview_node_sync(state, input).await,
        "jobs.replay" => preview_job_replay(state, input).await,
        _ => Err(ActionError::bad_request(format!(
            "action `{action_id}` does not support preview"
        ))),
    }
}

async fn preview_activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let quota = data_quota(input)?;
    quota.validate().map_err(billing_action_error)?;
    let persisted = load_preview_subscription(state, id).await?;
    let snapshot = persisted.subscription.snapshot();
    let next_id = snapshot.next_quota_id;
    let expires_at = now.saturating_add(u64::from(quota.duration_h) * 3600);
    Ok(preview_json(
        "subscriptions.activate_quota",
        &format!("A new data quota will be activated as quota #{next_id}."),
        &format!(
            "User #{id} will have {} quota(s) after activation.",
            snapshot.quotas.len() + 1
        ),
        json!([{
            "field": "quotas",
            "before": snapshot.quotas.len(),
            "after": snapshot.quotas.len() + 1,
        }]),
        Vec::new(),
        json!({
            "subscription_id": id,
            "quota_id": next_id,
            "terms": quota,
            "expires_at": expires_at,
        }),
    ))
}

async fn preview_redeem(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let token = input.get_str("token")?;
    let verified = crate::billing::verify_claim(&state.key, token).map_err(action_billing_error)?;
    verified.verify_time(now).map_err(action_billing_error)?;
    let subscription_token = input
        .get_optional_string("subscription_token")?
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(token) = subscription_token.as_deref() {
        crate::subscription_token::validate(token).map_err(ActionError::bad_request)?;
    }
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let product = snapshot
        .voucher_product(verified.provider_id, verified.product_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| {
            ActionError::bad_request(format!(
                "voucher product {}/{} is not mapped to an access group",
                verified.provider_id, verified.product_id
            ))
        })?;
    match snapshot
        .access_group_enabled(&product.access_group_id)
        .await
        .map_err(store_error)?
    {
        None => return Err(ActionError::not_found("access group not found")),
        Some(false) => return Err(ActionError::bad_request("access group is disabled")),
        Some(true) => {}
    }
    let existing_id = match &subscription_token {
        Some(subscription_token) => Some(
            snapshot
                .subscription_id_for_token(subscription_token)
                .await
                .map_err(store_error)?
                .ok_or_else(|| ActionError::not_found("unknown subscription token"))?,
        ),
        None => None,
    };
    let mut before_quotas = 0usize;
    let mut before_group = None;
    if let Some(id) = existing_id {
        let group = snapshot
            .subscription_access_group(id)
            .await
            .map_err(store_error)?;
        if let Some(existing) = &group
            && existing != &product.access_group_id
        {
            return Err(ActionError::conflict(format!(
                "voucher requires access group {}, but subscription has {existing}",
                product.access_group_id
            )));
        }
        let persisted = snapshot
            .load_subscription(id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
        before_quotas = persisted.subscription.quotas().len();
        before_group = group;
    }
    let redemption = snapshot
        .redemption(verified.provider_id, verified.order_id)
        .await
        .map_err(store_error)?;
    snapshot.finish().await.map_err(store_error)?;
    let target = existing_id
        .map(|id| format!("subscription #{id}"))
        .unwrap_or_else(|| format!("a new subscription in {}", product.access_group_id));
    let summary = format!("Voucher will add a quota to {target}.");
    let mut warnings = Vec::new();
    if let Some(existing) = redemption {
        warnings.push(format!(
            "Voucher was already redeemed for subscription #{}; apply is idempotent.",
            existing.subscription_id
        ));
    }
    Ok(preview_json(
        "vouchers.redeem",
        &summary,
        &format!(
            "Access Group {} will be used and {} quota(s) will be stacked.",
            product.access_group_id,
            before_quotas + 1
        ),
        json!([
            {
                "field": "quotas",
                "before": before_quotas,
                "after": before_quotas + 1,
            },
            {
                "field": "access_group_id",
                "before": before_group,
                "after": product.access_group_id,
            },
        ]),
        warnings,
        json!({
            "provider_id": verified.provider_id,
            "product_id": verified.product_id,
            "order_id": verified.order_id,
            "access_group_id": product.access_group_id,
            "subscription_id": existing_id,
            "top_up": existing_id.is_some(),
            "quota": verified.quota,
        }),
    ))
}

async fn preview_burn(
    state: &ApiState,
    input: &Map<String, Value>,
    void: bool,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let quota_id = input.get_u64("quota_id")?;
    let persisted = load_preview_subscription(state, id).await?;
    let quota = persisted.subscription.quota(quota_id).ok_or_else(|| {
        ActionError::not_found(format!("quota {quota_id} on user {id} does not exist"))
    })?;
    let mut warnings = Vec::new();
    if quota.burned() || quota.exhausted() {
        warnings.push("Quota is already spent; the action will be rejected.".into());
    }
    if !void && !quota.terms().burnable {
        warnings.push("Quota is not burnable; the action will be rejected.".into());
    }
    let action_id = if void {
        "subscriptions.void_quota"
    } else {
        "subscriptions.burn_quota"
    };
    Ok(preview_json(
        action_id,
        &format!("Quota #{quota_id} will be marked spent."),
        "Remaining quota or budget will be forfeited.",
        json!([
            {"field": "burned", "before": quota.burned(), "after": true},
            {"field": "remaining_bytes", "before": quota.remaining_bytes(), "after": 0},
        ]),
        warnings,
        json!({
            "subscription_id": id,
            "quota_id": quota_id,
            "remaining_bytes": quota.remaining_bytes(),
            "burnable": quota.terms().burnable,
        }),
    ))
}

async fn preview_set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let devices = u32::try_from(input.get_u64("devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let persisted = load_preview_subscription(state, id).await?;
    let before = persisted.subscription.active_devices();
    let eligible = |value: u32| {
        persisted
            .subscription
            .quotas()
            .iter()
            .filter(|quota| quota.is_eligible(now, value))
            .count()
    };
    let before_eligible = eligible(before);
    let after_eligible = eligible(devices);
    let mut warnings = Vec::new();
    if after_eligible < before_eligible {
        warnings.push(format!(
            "{} quota(s) may become ineligible.",
            before_eligible - after_eligible
        ));
    }
    Ok(preview_json(
        "subscriptions.set_devices",
        &format!("Active devices will change from {before} to {devices}."),
        &format!("{after_eligible} quota(s) will be eligible with the new device count."),
        json!([
            {"field": "active_devices", "before": before, "after": devices},
            {"field": "eligible_quotas", "before": before_eligible, "after": after_eligible},
        ]),
        warnings,
        json!({"subscription_id": id, "devices": devices}),
    ))
}

async fn preview_assign(
    state: &ApiState,
    input: &Map<String, Value>,
    assign: bool,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let subscription_id = input.get_u64("subscription_id")?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    if snapshot
        .load_subscription(subscription_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "user {subscription_id} does not exist"
        )));
    }
    let revoked = snapshot.node_revoked(node_id).await.map_err(store_error)?;
    if assign {
        validate_assignable_node(revoked, node_id)?;
    } else if revoked.is_none() {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    let current = snapshot
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
    snapshot.finish().await.map_err(store_error)?;
    let is_assigned = current.contains(&node_id);
    let mut warnings = Vec::new();
    if assign && is_assigned {
        warnings.push("Already assigned to this node.".into());
    }
    if !assign && !is_assigned {
        warnings.push("Not assigned to this node.".into());
    }
    let mut after: Vec<String> = current.iter().map(ToString::to_string).collect();
    if assign && !is_assigned {
        after.push(node_id.to_string());
        after.sort();
    }
    if !assign && is_assigned {
        let target = node_id.to_string();
        after.retain(|id| id != &target);
    }
    let action_id = if assign {
        "subscriptions.assign"
    } else {
        "subscriptions.unassign"
    };
    let verb = if assign {
        "be assigned to"
    } else {
        "be unassigned from"
    };
    Ok(preview_json(
        action_id,
        &format!("User #{subscription_id} will {verb} node {node_id}."),
        &format!("Current assignments: {}.", current.len()),
        json!([{
            "field": "assignments",
            "before": current.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "after": after,
        }]),
        warnings,
        json!({
            "subscription_id": subscription_id,
            "node_id": node_id.to_string(),
            "current_assignments": current.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
    ))
}

async fn preview_set_assignments(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let subscription_id = input.get_u64("subscription_id")?;
    let desired = input.get_node_ids()?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    if snapshot
        .load_subscription(subscription_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "user {subscription_id} does not exist"
        )));
    }
    for node_id in &desired {
        let revoked = snapshot.node_revoked(*node_id).await.map_err(store_error)?;
        validate_assignable_node(revoked, *node_id)?;
    }
    let current = snapshot
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
    snapshot.finish().await.map_err(store_error)?;
    let current_set: std::collections::BTreeSet<_> = current.iter().copied().collect();
    let desired_set: std::collections::BTreeSet<_> = desired.iter().copied().collect();
    let added: Vec<String> = desired_set
        .difference(&current_set)
        .map(ToString::to_string)
        .collect();
    let removed: Vec<String> = current_set
        .difference(&desired_set)
        .map(ToString::to_string)
        .collect();
    let mut warnings = Vec::new();
    if added.is_empty() && removed.is_empty() {
        warnings.push("The assignment set is unchanged; the job will be a no-op.".into());
    }
    Ok(preview_json(
        "subscriptions.set_assignments",
        &format!(
            "An assignment job will add {} and remove {} node(s).",
            added.len(),
            removed.len()
        ),
        &format!("Desired node set: {} node(s).", desired.len()),
        json!([{
            "field": "assignments",
            "before": current.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "after": desired.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }]),
        warnings,
        json!({
            "subscription_id": subscription_id,
            "node_ids": desired.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "added": added,
            "removed": removed,
        }),
    ))
}

async fn preview_node_provision(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let current = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?;
    Ok(preview_json(
        "nodes.provision",
        &format!("Node {node_id} credentials will be rotated."),
        "The node token and certificate fingerprint will be replaced; secrets are never shown in previews.",
        json!([{
            "field": "revoked",
            "before": current.unwrap_or(true),
            "after": false,
        }]),
        Vec::new(),
        json!({"node_id": node_id.to_string(), "existing": current.is_some()}),
    ))
}

async fn preview_node_revoke(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let revoked = input
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let before = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("node {node_id} does not exist")))?;
    Ok(preview_json(
        "nodes.revoke",
        &format!(
            "Node {node_id} will be {}.",
            if revoked { "revoked" } else { "restored" }
        ),
        "A revoked node cannot establish a control session.",
        json!([{"field": "revoked", "before": before, "after": revoked}]),
        Vec::new(),
        json!({"node_id": node_id.to_string(), "revoked": revoked}),
    ))
}

async fn preview_node_sync(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    if snapshot
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    let assignments = snapshot
        .assigned_marks_for_node(node_id)
        .await
        .map_err(store_error)?;
    snapshot.finish().await.map_err(store_error)?;
    Ok(preview_json(
        "nodes.sync",
        &format!(
            "Node {node_id} will receive a full replay of {} assignment(s).",
            assignments.len()
        ),
        "The master will resend Assign + Snapshot for each assignment and Unassign stale entries.",
        json!([{
            "field": "assignments",
            "before": assignments.len(),
            "after": assignments.len(),
        }]),
        Vec::new(),
        json!({"node_id": node_id.to_string(), "assignment_count": assignments.len()}),
    ))
}

async fn preview_job_replay(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let job_id = input.get_u64("job_id")?;
    let job = state
        .store
        .get_job(job_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("job {job_id} does not exist")))?;
    let mut warnings = Vec::new();
    if job.status != "applied" && job.status != "failed" {
        warnings.push(format!(
            "Job is {}; replay will be rejected until it is applied or failed.",
            job.status
        ));
    }
    Ok(preview_json(
        "jobs.replay",
        &format!("Job #{job_id} will be reset to pending and run again."),
        &format!("Kind: {}; current status: {}.", job.kind, job.status),
        json!([
            {"field": "status", "before": job.status, "after": "pending"},
            {"field": "replay_count", "before": job.replay_count, "after": job.replay_count + 1},
        ]),
        warnings,
        json!({"job_id": job_id, "kind": job.kind, "payload": job.payload}),
    ))
}

async fn load_preview_subscription(
    state: &ApiState,
    id: u64,
) -> Result<PersistedSubscription, ActionError> {
    state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))
}

fn preview_json(
    action_id: &str,
    summary: &str,
    description: &str,
    changes: Value,
    warnings: Vec<String>,
    details: Value,
) -> Value {
    json!({
        "dry_run": true,
        "action_id": action_id,
        "summary": summary,
        "description": description,
        "changes": changes,
        "warnings": warnings,
        "details": details,
    })
}
