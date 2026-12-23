//! Subscriptions action specs and handlers.

use super::*;

pub(super) fn subscriptions_specs_1() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscriptions.list",
            "List users",
            "Return a compact list of users, ordered by id.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![
                Field::new("query", "Search", FieldKind::String)
                    .description("Match user ids."),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(50)
                    .min(1)
                    .max(1000),
                Field::new("cursor", "Cursor", FieldKind::String)
                    .description("Opaque page cursor from a previous response.")
                    .advanced(),
            ],
        )
        .safe(),
        ActionSpec::new(
            "subscriptions.get",
            "Inspect user",
            "Return the exact persisted billing snapshot and a summary.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![sub_id()],
        )
        .safe()
        .audit_read(),
        ActionSpec::new(
            "subscriptions.channels",
            "List user channels",
            "List the channel subscriptions that share a public user URL.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![sub_id()],
        )
        .safe()
        .audit_read()
        .result("Channels for this user."),
        ActionSpec::new(
            "subscriptions.create_empty",
            "Create empty user",
            "Create a user with no access group or quotas.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("user_id", "Parent user ID", FieldKind::Integer).description(
                    "Omit to create a new user; set to add a channel under an existing user.",
                ),
                Field::new("name", "Name", FieldKind::String)
                    .description("Optional channel display name."),
            ],
        )
        .result("The created user id."),
        ActionSpec::new(
            "subscriptions.create",
            "Create user",
            "Create a user with an optional name, starter quota, or provisioning template.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("name", "Name", FieldKind::String)
                    .description("Optional display name."),
                Field::new("template_id", "Provisioning template", FieldKind::String)
                    .description(
                        "Optional provisioning template. It sets the user's Access Group and default quota terms.",
                    ),
                Field::new("gb", "Starter data (GiB)", FieldKind::Integer)
                    .min(0)
                    .description("Optional starter quota. Leave empty for no quota."),
                Field::new("duration_h", "Starter validity (hours)", FieldKind::Integer)
                    .default_value(720)
                    .min(1)
                    .max(8760),
                Field::new(
                    "device_limit",
                    "Starter device limit (0 unlimited)",
                    FieldKind::Integer,
                )
                .default_value(0)
                .min(0)
                .max(255),
                Field::new("burnable", "Starter quota may be burned", FieldKind::Boolean)
                    .default_value(false),
            ],
        )
        .result("The created user id, access group, and optional quota."),
        ActionSpec::new(
            "subscriptions.activate_quota",
            "Add quota",
            "Activate an all-day or windowed prepaid quota on this subscription.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("gb", "Quota (GiB)", FieldKind::Integer)
                    .required()
                    .min(1)
                    .max(u32::MAX as i64),
                Field::new("duration_h", "Validity (hours)", FieldKind::Integer)
                    .default_value(720)
                    .min(1)
                    .max(8760),
                Field::new("priority", "Priority (0 highest)", FieldKind::Integer)
                    .default_value(10)
                    .min(0)
                    .max(255),
                Field::new("device_limit", "Device limit (0 unlimited)", FieldKind::Integer)
                    .default_value(0)
                    .min(0)
                    .max(255),
                Field::new("burnable", "User may burn", FieldKind::Boolean)
                    .default_value(false),
                schedule_field(),
            ],
        ),
        ActionSpec::new(
            "subscriptions.burn_quota",
            "Burn quota",
            "Forfeit a quota's remaining bytes or budget.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("quota_id", "Quota ID", FieldKind::Integer)
                    .required()
                    .min(0),
            ],
        )
        .confirm(
            Confirm::new(
                "Burn this quota?",
                "Remaining quota/budget is forfeited immediately.",
            )
            .confirm_label("Burn")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "subscriptions.void_quota",
            "Void quota",
            "Void an activated quota as operator compensation. The burnable flag is ignored.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("quota_id", "Quota ID", FieldKind::Integer)
                    .required()
                    .min(0),
            ],
        )
        .danger(DangerLevel::Warning),
    ]
}
pub(super) fn subscriptions_specs_2() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscriptions.set_devices",
            "Set active devices",
            "Update the concurrent device count used by quota limits.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("devices", "Active devices", FieldKind::Integer)
                    .required()
                    .min(0)
                    .max(u32::MAX as i64),
            ],
        ),
        ActionSpec::new(
            "subscriptions.assign",
            "Assign to node",
            "Assign a user to a node for metering.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
                sub_id(),
            ],
        ),
        ActionSpec::new(
            "subscriptions.unassign",
            "Unassign from node",
            "Remove a user assignment from a node.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
                sub_id(),
            ],
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.set_assignments",
            "Set node assignments",
            "Queue the authoritative node set for a user. The fleet applies it as a job.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("node_ids", "Node IDs", FieldKind::Json)
                    .required()
                    .description(
                        "JSON array of node ULIDs. An empty array removes all assignments.",
                    ),
            ],
        )
        .result("Queued job id, target nodes, and pending status."),
        ActionSpec::new(
            "subscriptions.batch_activate_quota",
            "Add quota to selected",
            "Add the same quota to every selected user.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("gb", "Quota (GiB)", FieldKind::Integer)
                    .required()
                    .min(1)
                    .max(u32::MAX as i64),
                Field::new("duration_h", "Validity (hours)", FieldKind::Integer)
                    .default_value(720)
                    .min(1)
                    .max(8760),
                Field::new("priority", "Priority (0 highest)", FieldKind::Integer)
                    .default_value(10)
                    .min(0)
                    .max(255),
                Field::new(
                    "device_limit",
                    "Device limit (0 unlimited)",
                    FieldKind::Integer,
                )
                .default_value(0)
                .min(0)
                .max(255),
                Field::new("burnable", "User may burn", FieldKind::Boolean).default_value(false),
                schedule_field(),
            ],
        )
        .confirm(Confirm::new(
            "Add a quota to the selected users?",
            "This adds a new quota to every selected user.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_set_devices",
            "Set devices on selected",
            "Set the same active device count on every selected user.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("devices", "Active devices", FieldKind::Integer)
                    .required()
                    .min(0)
                    .max(u32::MAX as i64),
            ],
        )
        .confirm(Confirm::new(
            "Set the device count on the selected users?",
            "Quota eligibility is re-evaluated for every selected user.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_assign",
            "Assign selected to node",
            "Assign every selected user to one node.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
            ],
        )
        .confirm(Confirm::new(
            "Assign the selected users?",
            "All selected users are assigned to the chosen node.",
        ))
        .danger(DangerLevel::Warning),
    ]
}
pub(super) fn subscriptions_specs_3() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "subscriptions.batch_unassign",
            "Unassign selected from node",
            "Remove every selected user from one node.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
            ],
        )
        .confirm(Confirm::new(
            "Unassign the selected users?",
            "All selected users are removed from the chosen node.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.access",
            "User access and route",
            "Read a user's fwmark, access group, quotas, allowed inbounds/outbounds, and routes.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![sub_id()],
        )
        .safe()
        .audit_read()
        .result("Access group, quotas, and route plan."),
        ActionSpec::new(
            "subscriptions.devices",
            "Subscription devices",
            "List devices observed from subscription requests, newest first.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![sub_id()],
        )
        .safe()
        .audit_read()
        .result("Observed devices and last-seen times."),
        ActionSpec::new(
            "subscriptions.set_user",
            "Set public user",
            "Move this channel subscription under a public user.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("user_id", "User ID", FieldKind::Integer).required(),
            ],
        )
        .result("Updated user."),
        ActionSpec::new(
            "subscriptions.set_access_group",
            "Set access group",
            "Assign or replace the single Access Group that governs this user's access and node assignments.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("access_group_id", "Access group ID", FieldKind::String).required(),
            ],
        )
        .confirm(
            Confirm::new(
                "Set this access group?",
                "Access, provisioned credentials, and routes are reconciled to the chosen group.",
            )
            .confirm_label("Set access group")
            .danger(DangerLevel::Warning),
        )
        .result("Updated access and quotas."),
        ActionSpec::new(
            "subscriptions.apply_template",
            "Apply provisioning template",
            "Apply a provisioning template's Access Group and default quota to this user. A user may have only one Access Group, so a different template is rejected.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("template_id", "Template ID", FieldKind::String)
                    .required()
                    .description("Provisioning template to apply."),
            ],
        )
        .confirm(
            Confirm::new(
                "Apply this provisioning template?",
                "The user receives the template's Access Group and default quota.",
            )
            .confirm_label("Apply")
            .danger(DangerLevel::Warning),
        )
        .result("Updated access and subscription URL."),
        ActionSpec::new(
            "subscriptions.rotate_token",
            "Rotate subscription URL",
            "Generate a new bearer token for this user's public subscription URL.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![sub_id()],
        )
        .confirm(
            Confirm::new(
                "Rotate this subscription URL?",
                "The old URL stops working immediately. Clients must import the new URL.",
            )
            .confirm_label("Rotate")
            .danger(DangerLevel::Warning),
        )
        .result("The subscription's new public URL."),
        ActionSpec::new(
            "subscriptions.set_route",
            "Set user route",
            "Select the outbound for this user, optionally for one inbound.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("outbound_id", "Outbound ID", FieldKind::String).required(),
                Field::new("inbound_id", "Inbound ID", FieldKind::String)
                    .advanced()
                    .description("Omit for the subscription-wide default route."),
            ],
        )
        .result("Updated route plan."),
        ActionSpec::new(
            "subscriptions.clear_route",
            "Clear user route",
            "Remove a route override so the subscription-wide default applies.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("inbound_id", "Inbound ID", FieldKind::String)
                    .description("Omit to clear the subscription-wide default route."),
            ],
        )
        .result("Updated route plan."),
    ]
}
pub(super) fn vouchers_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "vouchers.products.list",
            "List voucher products",
            "List voucher (provider, product) mappings to Access Groups.",
            "vouchers",
            vec!["subscriptions.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Voucher product mappings."),
        ActionSpec::new(
            "vouchers.products.set",
            "Set voucher product",
            "Map a voucher (provider_id, product_id) pair to the Access Group it may bootstrap or top up.",
            "vouchers",
            vec!["vouchers.write".into()],
            vec![
                Field::new("provider_id", "Provider ID", FieldKind::Integer)
                    .required()
                    .min(0)
                    .max(65535),
                Field::new("product_id", "Product ID", FieldKind::Integer)
                    .required()
                    .min(0)
                    .max(65535),
                Field::new("access_group_id", "Access group ID", FieldKind::String).required(),
            ],
        )
        .confirm(
            Confirm::new(
                "Map this voucher product?",
                "Vouchers with this provider and product id can only bootstrap or top up this Access Group.",
            )
            .confirm_label("Save mapping")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning)
        .result("Saved voucher product mapping."),
        ActionSpec::new(
            "vouchers.products.delete",
            "Delete voucher product",
            "Remove a voucher (provider, product) mapping.",
            "vouchers",
            vec!["vouchers.write".into()],
            vec![
                Field::new("provider_id", "Provider ID", FieldKind::Integer)
                    .required()
                    .min(0)
                    .max(65535),
                Field::new("product_id", "Product ID", FieldKind::Integer)
                    .required()
                    .min(0)
                    .max(65535),
            ],
        )
        .confirm(
            Confirm::new(
                "Delete this voucher product mapping?",
                "New vouchers for this product will be rejected until it is mapped again.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "vouchers.redeem",
            "Redeem voucher",
            "Redeem a muv token. Omit the subscription token to bootstrap a new subscription; provide it to top up that subscription.",
            "vouchers",
            vec!["vouchers.write".into()],
            vec![
                Field::new("token", "Voucher token", FieldKind::Secret).required(),
                Field::new(
                    "subscription_token",
                    "Subscription token (top-up only)",
                    FieldKind::String,
                )
                .description(
                    "Bearer token from the subscription URL. Omit to bootstrap a new subscription.",
                ),
            ],
        )
        .confirm(
            Confirm::new(
                "Redeem this voucher?",
                "A voucher can only be redeemed once. The resulting quota is activated immediately.",
            )
            .confirm_label("Redeem"),
        )
        .danger(DangerLevel::Warning),
    ]
}

pub(super) fn voucher_product_json(product: crate::store::VoucherProductRecord) -> Value {
    json!({
        "provider_id": product.provider_id,
        "product_id": product.product_id,
        "access_group_id": product.access_group_id,
        "created_at": product.created_at,
        "updated_at": product.updated_at,
    })
}

pub(super) async fn list_voucher_products(state: &ApiState) -> Result<Value, ActionError> {
    let products = state
        .store
        .list_voucher_products()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "products": products
            .into_iter()
            .map(voucher_product_json)
            .collect::<Vec<_>>()
    }))
}

fn voucher_product_ids(input: &Map<String, Value>) -> Result<(u16, u16), ActionError> {
    let provider_id = u16::try_from(input.get_u64("provider_id")?)
        .map_err(|_| ActionError::bad_request("provider_id is out of range"))?;
    let product_id = u16::try_from(input.get_u64("product_id")?)
        .map_err(|_| ActionError::bad_request("product_id is out of range"))?;
    Ok((provider_id, product_id))
}

pub(super) async fn set_voucher_product(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let (provider_id, product_id) = voucher_product_ids(input)?;
    let access_group_id = input.get_str("access_group_id")?;
    let product = state
        .store
        .set_voucher_product(provider_id, product_id, access_group_id, now)
        .await
        .map_err(store_error)?;
    Ok(voucher_product_json(product))
}

pub(super) async fn delete_voucher_product(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let (provider_id, product_id) = voucher_product_ids(input)?;
    let deleted = state
        .store
        .delete_voucher_product(provider_id, product_id)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "provider_id": provider_id,
        "product_id": product_id,
        "deleted": deleted,
    }))
}

pub(super) async fn list_subscriptions(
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
pub(super) async fn list_channels(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let user_id = state
        .store
        .user_id_for_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let channels = state
        .store
        .channel_summaries_for_user(user_id)
        .await
        .map_err(store_error)?;
    let all_data = principal.can_all("subscriptions.read");
    let mut entries = Vec::with_capacity(channels.len());
    let mut canonical_url = String::new();
    for channel in channels {
        if !all_data
            && state
                .store
                .subscription_manager(channel.id)
                .await
                .map_err(store_error)?
                != Some(Some(principal.user_id))
        {
            continue;
        }
        let access = state
            .store
            .subscription_access(channel.id)
            .await
            .map_err(store_error)?;
        let token = state
            .store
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
    Ok(json!({
        "user_id": user_id,
        "subscription_id": id,
        "canonical_url": canonical_url,
        "channels": entries,
    }))
}
pub(super) async fn get_subscription(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("subscription_id")?;
    let persisted = state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    let assignments = state.store.nodes_for(id).await.map_err(store_error)?;
    let name = state
        .store
        .subscription_name(id)
        .await
        .map_err(store_error)?;
    let user_id = state
        .store
        .user_id_for_subscription(id)
        .await
        .map_err(store_error)?
        .unwrap_or(id);
    let access = state
        .store
        .subscription_access(id)
        .await
        .map_err(store_error)?;
    let token = state
        .store
        .subscription_token(id)
        .await
        .map_err(store_error)?;
    let (snapshot, overage_bytes) =
        overage::snapshot(state, id, persisted.subscription.snapshot()).await?;
    let mut summary = subscription_json(&persisted.subscription, persisted.control_version);
    summary["access_group_id"] = json!(access.access_group_id);
    summary["overage_bytes"] = json!(overage_bytes);
    summary["net_remaining_bytes"] = json!(
        i128::from(summary["remaining_bytes"].as_u64().unwrap_or(0)) - i128::from(overage_bytes)
    );
    Ok(json!({
        "subscription_id": id,
        "user_id": user_id,
        "name": name,
        "control_version": persisted.control_version,
        "snapshot": snapshot,
        "summary": summary,
        "access_group_id": access.access_group_id,
        "subscription_url": token.as_deref().map(|token| subscription_url(state, token)).unwrap_or_default(),
        "inbound_ids": access.inbound_ids,
        "outbound_ids": access.outbound_ids,
        "assignments": assignments.iter().map(|node| node.to_string()).collect::<Vec<_>>(),
    }))
}
pub(super) async fn create(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get_optional_string("name")?;
    let template_id = input.get_optional_string("template_id")?;
    if let Some(template_id) = &template_id {
        let template = state
            .store
            .list_provisioning_templates()
            .await
            .map_err(store_error)?
            .into_iter()
            .find(|template| &template.template_id == template_id)
            .ok_or_else(|| ActionError::not_found("provisioning template not found"))?;
        if !template.enabled {
            return Err(ActionError::bad_request(
                "provisioning template is disabled",
            ));
        }
        match state
            .store
            .access_group_enabled(&template.access_group_id)
            .await
            .map_err(store_error)?
        {
            None => return Err(ActionError::not_found("access group not found")),
            Some(false) => return Err(ActionError::bad_request("access group is disabled")),
            Some(true) => {}
        }
    }
    let starter_gb = match input.get("gb") {
        None | Some(Value::Null) => None,
        Some(_) => Some(input.get_u64("gb")?),
    };
    let starter_gb = starter_gb.filter(|gb| *gb > 0 && template_id.is_none());

    let mut quota_input = input.clone();
    quota_input
        .entry("duration_h".to_owned())
        .or_insert_with(|| json!(720));
    quota_input
        .entry("priority".to_owned())
        .or_insert_with(|| json!(10));
    quota_input
        .entry("device_limit".to_owned())
        .or_insert_with(|| json!(0));

    let id = state
        .store
        .next_subscription_id()
        .await
        .map_err(store_error)?;
    let mut subscription = Subscription::new(id);
    let quota_id = match starter_gb {
        Some(_) => Some(
            subscription
                .activate(data_quota(&quota_input)?, now)
                .map_err(billing_action_error)?,
        ),
        None => None,
    };

    state
        .store
        .insert_subscription_named(&subscription, name.as_deref(), 1, now)
        .await
        .map_err(store_error)?;
    state
        .store
        .set_subscription_manager(id, principal.user_id)
        .await
        .map_err(store_error)?;
    let mut access_group_id = None;
    let mut subscription_url_value = None;
    let mut quota_id = quota_id;
    if let Some(template_id) = &template_id {
        let applied = match apply_template_for_subscription(state, id, template_id, now).await {
            Ok(applied) => applied,
            Err(error) => {
                let _ = state.store.batch_delete_subscriptions(&[id], now).await;
                return Err(error);
            }
        };
        access_group_id = applied["access_group_id"].as_str().map(str::to_owned);
        quota_id = applied["quota_id"].as_u64().or(quota_id);
        subscription_url_value = applied["subscription_url"].as_str().map(str::to_owned);
    }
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
        "template_id": template_id,
        "access_group_id": access_group_id,
        "subscription_url": subscription_url_value,
        "quota_id": quota_id,
        "created": true,
    }))
}
pub(super) async fn create_empty(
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
    let subscription = Subscription::new(id);
    state
        .store
        .insert_imported_subscription(
            &subscription,
            name.as_deref(),
            user_id,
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
        json!({ "subscription_id": id, "user_id": user_id, "name": name }),
        now,
    )
    .await;
    Ok(json!({ "subscription_id": id, "user_id": user_id, "name": name, "created": true }))
}
pub(super) async fn set_subscription_user(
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
pub(super) async fn activate(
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
pub(super) async fn batch_activate(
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
pub(super) async fn batch_set_devices(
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
pub(super) async fn batch_assign(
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
pub(super) async fn batch_unassign(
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
pub(super) async fn burn_quota(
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
pub(super) async fn void_quota(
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
pub(super) async fn set_devices(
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
pub(super) async fn assign(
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
pub(super) async fn unassign(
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
pub(super) fn subscription_url(state: &ApiState, token: &str) -> String {
    crate::subscription_token::url(&state.public_url, token)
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
pub(super) async fn redeem(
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
pub(super) async fn get_subscription_access(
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
pub(super) async fn list_subscription_devices(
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
pub(super) async fn rotate_token(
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
pub(super) async fn apply_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = input.get_u64("subscription_id")?;
    ensure_subscription(state, subscription_id).await?;
    let template_id = input.get_str("template_id")?.to_owned();
    apply_template_for_subscription(state, subscription_id, &template_id, now).await
}

pub(super) async fn apply_template_for_subscription(
    state: &ApiState,
    subscription_id: u64,
    template_id: &str,
    now: u64,
) -> Result<Value, ActionError> {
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

/// Replace a subscription's Access Group and reconcile credentials and routes.
pub(super) async fn set_access_group(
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

pub(super) async fn clear_subscription_route(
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
pub(super) async fn set_subscription_route(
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
