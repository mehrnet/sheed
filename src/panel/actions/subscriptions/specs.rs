use super::*;

fn billing_mode_field(required: bool) -> Field {
    let field = Field::new("billing_mode", "Billing mode", FieldKind::Select)
        .choices([("stacked", "Stacked quotas"), ("fixed", "Fixed quota #0")])
        .description(
            "Stacked adds quotas; fixed allows only one mutable quota #0 and rejects stacking.",
        );
    if required {
        field.required()
    } else {
        field.default_value("stacked")
    }
}

pub(crate) fn subscriptions_specs_1() -> Vec<ActionSpec> {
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
            "Create a user with no access group or quotas in stacked or fixed billing mode.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("user_id", "Parent user ID", FieldKind::Integer).description(
                    "Omit to create a new user; set to add a channel under an existing user.",
                ),
                Field::new("name", "Name", FieldKind::String)
                    .description("Optional channel display name."),
                billing_mode_field(false),
            ],
        )
        .result("The created user id."),
        ActionSpec::new(
            "subscriptions.create",
            "Create user",
            "Create a user with an optional name, billing mode, starter quota, or provisioning template.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("name", "Name", FieldKind::String)
                    .description("Optional display name."),
                billing_mode_field(false),
                Field::new("template_id", "Provisioning template", FieldKind::String)
                    .description(
                        "Optional provisioning template. It sets the user's Access Group and default quota terms.",
                    ),
                Field::new("bytes", "Starter data (bytes)", FieldKind::Integer)
                    .min(0)
                    .description(
                        "Optional starter quota in bytes. 0 means unlimited data; omit for no quota.",
                    ),
                Field::new("expires_at", "Starter expiry (Unix seconds)", FieldKind::Integer)
                    .min(0)
                    .description(
                        "Absolute Unix expiry for the starter quota. 0 or omitted means never.",
                    ),
                Field::new("burnable", "Starter quota may be burned", FieldKind::Boolean)
                    .default_value(false),
            ],
        )
        .result("The created user id, access group, and optional quota."),
        ActionSpec::new(
            "subscriptions.activate_quota",
            "Add quota",
            "Activate an all-day or windowed prepaid quota on this stacked-billing subscription.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("bytes", "Quota (bytes)", FieldKind::Integer)
                    .required()
                    .min(0)
                    .description("Data allowance in bytes; 0 means unlimited."),
                Field::new("expires_at", "Expiry (Unix seconds)", FieldKind::Integer)
                    .min(0)
                    .description("Absolute Unix expiry; 0 or omitted means never expires."),
                Field::new("priority", "Priority (0 highest)", FieldKind::Integer)
                    .default_value(10)
                    .min(0)
                    .max(255),
                Field::new("burnable", "User may burn", FieldKind::Boolean)
                    .default_value(false),
                schedule_field(),
            ],
        ),
        ActionSpec::new(
            "subscriptions.update_quota",
            "Update fixed quota",
            "Update the data allowance or expiry of a fixed-billing user's quota #0 in place, preserving used bytes.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("bytes", "Quota (bytes)", FieldKind::Integer)
                    .min(0)
                    .description(
                        "New data allowance in bytes; 0 means unlimited. Omit to keep unchanged.",
                    ),
                Field::new("expires_at", "Expiry (Unix seconds)", FieldKind::Integer)
                    .min(0)
                    .description(
                        "New absolute Unix expiry; 0 means never expires. Omit to keep unchanged.",
                    ),
            ],
        )
        .result("Updated quota #0 and snapshot summary."),
        ActionSpec::new(
            "subscriptions.set_billing_mode",
            "Set billing mode",
            "Switch a subscription between stacked quotas and fixed single-quota #0 billing.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![sub_id(), billing_mode_field(true)],
        )
        .confirm(
            Confirm::new(
                "Change this billing mode?",
                "Switching to fixed requires an empty quota set or only quota #0. Switching to stacked keeps existing quotas.",
            )
            .confirm_label("Set billing mode")
            .danger(DangerLevel::Warning),
        )
        .result("Updated billing mode and snapshot summary."),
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
pub(crate) fn subscriptions_specs_2() -> Vec<ActionSpec> {
    vec![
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
                Field::new("bytes", "Quota (bytes)", FieldKind::Integer)
                    .required()
                    .min(0)
                    .description("Data allowance in bytes; 0 means unlimited."),
                Field::new("expires_at", "Expiry (Unix seconds)", FieldKind::Integer)
                    .min(0)
                    .description("Absolute Unix expiry; 0 or omitted means never expires."),
                Field::new("priority", "Priority (0 highest)", FieldKind::Integer)
                    .default_value(10)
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
pub(crate) fn subscriptions_specs_3() -> Vec<ActionSpec> {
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
pub(crate) fn vouchers_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "vouchers.products.list",
            "List voucher products",
            "List voucher (provider, product) mappings to Access Groups and quota plans.",
            "vouchers",
            vec!["subscriptions.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Voucher product mappings."),
        ActionSpec::new(
            "vouchers.redemptions.list",
            "List voucher redemptions",
            "List redeemed voucher orders and the subscriptions they credited, newest first. Voucher tokens are never returned.",
            "vouchers",
            vec!["subscriptions.read".into()],
            vec![
                Field::new("provider_id", "Provider ID", FieldKind::Integer)
                    .min(0)
                    .max(65535),
                Field::new("subscription_id", "Subscription ID", FieldKind::Integer).min(0),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(50)
                    .min(1)
                    .max(200),
                Field::new("cursor", "Cursor", FieldKind::Integer).advanced(),
            ],
        )
        .safe()
        .audit_read()
        .result("Redemption history without voucher tokens and a next cursor."),
        ActionSpec::new(
            "vouchers.products.set",
            "Set voucher product",
            "Map a voucher (provider_id, product_id) pair to the Access Group and quota plan it may bootstrap or top up.",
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
                Field::new("quota_bytes", "Plan data (bytes)", FieldKind::Integer)
                    .min(0)
                    .description(
                        "Optional product-plan allowance in bytes for new product-plan vouchers; 0 means unlimited. Omit to keep access-only legacy tokens.",
                    ),
                Field::new("validity_seconds", "Plan validity (seconds)", FieldKind::Integer)
                    .min(0)
                    .advanced()
                    .description(
                        "Validity from redemption of new product-plan vouchers; 0 or omitted means never expires.",
                    ),
            ],
        )
        .confirm(
            Confirm::new(
                "Map this voucher product?",
                "Vouchers with this provider and product id can only bootstrap or top up this Access Group using this plan.",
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
                    FieldKind::Secret,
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
