//! The action registry: manifest definitions and execution.
//!
//! The master owns this list. The CLI and web UI only render what the manifest
//! says; adding an action here automatically exposes it (subject to
//! permissions) in both interfaces.

use serde_json::{Map, Value, json};
use sheed_api::{
    ActionSpec, Confirm, DangerLevel, Field, FieldKind, MANIFEST_VERSION, Manifest, NavItem,
    Principal,
};
use sheed_billing::{Amount, Package, Schedule, Subscription};
use sheed_control::DrainReason;
use sheed_store::{Job, JobLog, PersistedSubscription, RedeemOutcome, RedeemTarget, StoreError};

use crate::api::ApiState;

#[derive(Debug, Clone)]
pub struct ActionError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl ActionError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "bad_request",
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: 404,
            code: "not_found",
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: 409,
            code: "conflict",
            message: message.into(),
        }
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            status: 503,
            code: "unavailable",
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            status: 500,
            code: "internal",
            message: message.into(),
        }
    }
}

fn sub_id() -> Field {
    Field::new("subscription_id", "Subscription ID", FieldKind::Integer)
        .required()
        .min(0)
}

fn multi_sub_id() -> Field {
    Field::new("subscriptions", "Subscriptions", FieldKind::Json)
        .required()
        .advanced()
        .description("JSON array of subscription ids (1–1000).")
}

fn schedule_field() -> Field {
    Field::new("schedule", "Daily window (JSON)", FieldKind::Json)
        .description(
            "Optional: {\"tz_offset_15m\":14,\"days\":127,\"start_slot\":8,\"end_slot\":28}. \
             Omit for an all-day package.",
        )
        .advanced()
}

fn quota_package(input: &Map<String, Value>) -> Result<Package, ActionError> {
    let gb = get_u64(input, "gb")?;
    let gb = u32::try_from(gb).map_err(|_| ActionError::bad_request("gb is too large"))?;
    build_package(input, Amount::Quota { gb })
}

fn roaming_package(input: &Map<String, Value>) -> Result<Package, ActionError> {
    let rate = get_u64(input, "centi_per_gb")?;
    let rate =
        u32::try_from(rate).map_err(|_| ActionError::bad_request("centi_per_gb is too large"))?;
    build_package(input, Amount::Roaming { centi_per_gb: rate })
}

fn build_package(input: &Map<String, Value>, amount: Amount) -> Result<Package, ActionError> {
    let duration_h = u16::try_from(get_u64(input, "duration_h")?)
        .map_err(|_| ActionError::bad_request("duration_h is too large"))?;
    let priority = u8::try_from(get_u64(input, "priority")?)
        .map_err(|_| ActionError::bad_request("priority is too large"))?;
    let device_limit = u8::try_from(get_u64(input, "device_limit")?)
        .map_err(|_| ActionError::bad_request("device_limit is too large"))?;
    let burnable = input
        .get("burnable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let schedule = match input.get("schedule") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value::<Schedule>(value.clone())
                .map_err(|error| ActionError::bad_request(format!("invalid schedule: {error}")))?,
        ),
    };
    Ok(Package {
        amount,
        schedule,
        duration_h,
        device_limit,
        priority,
        burnable,
    })
}

pub fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "server.status",
            "Server status",
            "Master lifecycle, database reachability, and ledger size.",
            "overview",
            vec!["system.read".into()],
            vec![],
        )
        .safe()
        .result("Lifecycle, readiness, subscription/node counts, version."),
        ActionSpec::new(
            "jobs.list",
            "List jobs",
            "List queued, applied, and failed fleet jobs.",
            "jobs",
            vec!["system.read".into()],
            vec![
                Field::new("status", "Status", FieldKind::Select)
                    .choices([
                        ("all", "All"),
                        ("pending", "Pending"),
                        ("applied", "Applied"),
                        ("failed", "Failed"),
                    ])
                    .default_value("all"),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(50)
                    .min(1)
                    .max(200),
                Field::new("cursor", "Cursor", FieldKind::Integer).advanced(),
            ],
        )
        .safe()
        .result("Jobs with status counts and a next cursor."),
        ActionSpec::new(
            "jobs.get",
            "Get job",
            "Read a job, its payload/result, and its structured log.",
            "jobs",
            vec!["system.read".into()],
            vec![
                Field::new("job_id", "Job ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .result("Job detail and ordered log entries."),
        ActionSpec::new(
            "jobs.replay",
            "Replay job",
            "Reset a finished job to pending and run it again.",
            "jobs",
            vec!["system.write".into()],
            vec![
                Field::new("job_id", "Job ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .result("The replayed job."),
        ActionSpec::new(
            "subscriptions.list",
            "List subscriptions",
            "Return a compact list of subscriptions, ordered by id.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![
                Field::new("query", "Search", FieldKind::String)
                    .description("Match subscription ids."),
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
            "Inspect subscription",
            "Return the exact persisted billing snapshot and a summary.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![sub_id()],
        )
        .safe(),
        ActionSpec::new(
            "subscriptions.create_empty",
            "Create empty subscription",
            "Create a subscription with no packages and zero balance.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![sub_id()],
        )
        .result("The created subscription id."),
        ActionSpec::new(
            "subscriptions.create",
            "Create subscription",
            "Create an empty subscription with a machine-appointed id.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![],
        )
        .result("The created subscription id."),
        ActionSpec::new(
            "subscriptions.activate_quota",
            "Activate quota package",
            "Activate an all-day or windowed prepaid quota package.",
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
            "subscriptions.activate_roaming",
            "Activate roaming pass",
            "Activate a per-GiB pass that drains the shared subscription balance.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("centi_per_gb", "Rate (centi/GiB)", FieldKind::Integer)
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
            "subscriptions.credit",
            "Credit balance",
            "Add centi-units to the subscription balance.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("centi", "Amount (centi)", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("note", "Note", FieldKind::String),
            ],
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.debit",
            "Debit balance",
            "Remove centi-units from the subscription balance.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("centi", "Amount (centi)", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("note", "Note", FieldKind::String),
            ],
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.burn",
            "Burn package",
            "Forfeit a package's remaining quota or budget.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("package_id", "Package ID", FieldKind::Integer)
                    .required()
                    .min(0),
            ],
        )
        .confirm(
            Confirm::new(
                "Burn this package?",
                "Remaining quota/budget is forfeited immediately.",
            )
            .confirm_label("Burn")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "subscriptions.void_package",
            "Void package",
            "Void an activated package as an operator compensation. The burnable flag is ignored.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("package_id", "Package ID", FieldKind::Integer)
                    .required()
                    .min(0),
            ],
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.set_devices",
            "Set active devices",
            "Update the concurrent device count used by package limits.",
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
            "Assign a subscription to a node for metering.",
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
            "Remove a subscription assignment from a node.",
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
            "Queue the authoritative node set for a subscription. The fleet applies it as a job.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("node_ids", "Node IDs", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs. An empty array removes all assignments."),
            ],
        )
        .result("Queued job id, target nodes, and pending status."),
        ActionSpec::new(
            "subscriptions.batch_credit",
            "Credit selected subscriptions",
            "Add centi-units to every selected subscription in one transaction.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("centi", "Amount (centi)", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("note", "Note", FieldKind::String),
            ],
        )
        .confirm(
            Confirm::new(
                "Credit the selected subscriptions?",
                "Every selected balance changes immediately and atomically.",
            )
            .confirm_label("Credit all"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_debit",
            "Debit selected subscriptions",
            "Remove centi-units from every selected subscription in one transaction.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("centi", "Amount (centi)", FieldKind::Integer)
                    .required()
                    .min(1),
                Field::new("note", "Note", FieldKind::String),
            ],
        )
        .confirm(
            Confirm::new(
                "Debit the selected subscriptions?",
                "The whole batch is rejected if any balance would go below zero.",
            )
            .confirm_label("Debit all"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_activate_quota",
            "Activate quota package on selected",
            "Grant the same quota package to every selected subscription.",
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
                Field::new("device_limit", "Device limit (0 unlimited)", FieldKind::Integer)
                    .default_value(0)
                    .min(0)
                    .max(255),
                Field::new("burnable", "User may burn", FieldKind::Boolean)
                    .default_value(false),
                schedule_field(),
            ],
        )
        .confirm(Confirm::new(
            "Activate a quota package on the selected subscriptions?",
            "This grants a new package on every selected subscription.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_activate_roaming",
            "Activate roaming pass on selected",
            "Grant the same roaming pass to every selected subscription.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                multi_sub_id(),
                Field::new("centi_per_gb", "Rate (centi/GiB)", FieldKind::Integer)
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
        )
        .confirm(Confirm::new(
            "Activate a roaming pass on the selected subscriptions?",
            "This grants a new balance-funded package on every selected subscription.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_set_devices",
            "Set devices on selected",
            "Set the same active device count on every selected subscription.",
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
            "Set the device count on the selected subscriptions?",
            "Package eligibility is re-evaluated for every selected subscription.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_assign",
            "Assign selected to node",
            "Assign every selected subscription to one node.",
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
            "Assign the selected subscriptions?",
            "All selected subscriptions are assigned to the chosen node.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_unassign",
            "Unassign selected from node",
            "Remove every selected subscription from one node.",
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
            "Unassign the selected subscriptions?",
            "All selected subscriptions are removed from the chosen node.",
        ))
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "vouchers.redeem",
            "Redeem voucher",
            "Redeem a muv token, bootstrapping an account or topping up an existing one.",
            "vouchers",
            vec!["vouchers.write".into()],
            vec![
                Field::new("token", "Voucher token", FieldKind::Secret).required(),
                Field::new("target", "Target", FieldKind::Select)
                    .choices([("bootstrap", "Bootstrap new account"), ("topup", "Top up existing account")])
                    .default_value("bootstrap"),
                Field::new(
                    "subscription_id",
                    "Subscription ID (top-up only)",
                    FieldKind::Integer,
                )
                .min(0),
            ],
        )
        .confirm(
            Confirm::new(
                "Redeem this voucher?",
                "A voucher can only be redeemed once. The resulting package is activated immediately.",
            )
            .confirm_label("Redeem"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "nodes.list",
            "List nodes",
            "List registered nodes and their revocation state.",
            "nodes",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe(),
        ActionSpec::new(
            "nodes.provision",
            "Provision node",
            "Bind a node id to a certificate fingerprint and token.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
                Field::new("token", "Node token", FieldKind::Secret).required(),
                Field::new(
                    "cert_fingerprint",
                    "Certificate SHA-256 (hex)",
                    FieldKind::String,
                )
                .required()
                .description("64 hexadecimal characters; the client certificate DER digest."),
            ],
        )
        .confirm(
            Confirm::new(
                "Provision or rotate this node?",
                "This replaces the node's token and certificate fingerprint and clears revocation.",
            )
            .confirm_label("Provision"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "nodes.sync",
            "Sync node",
            "Queue a full assignment/snapshot replay for one node.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
            ],
        )
        .result("Queued node sync job."),
        ActionSpec::new(
            "nodes.revoke",
            "Revoke node",
            "Reject a node at its next Hello.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String)
                    .required()
                    .description("Machine-appointed 26-character node ULID."),
                Field::new("revoked", "Revoked", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Change node revocation?",
                "A revoked node cannot establish a control session.",
            )
            .confirm_label("Revoke")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "nodes.drain",
            "Drain this master",
            "Send Drain to connected nodes and wait for the process to exit.",
            "nodes",
            vec!["nodes.write".into(), "system.write".into()],
            vec![
                Field::new("deadline_seconds", "Deadline (seconds)", FieldKind::Integer)
                    .default_value(30)
                    .min(1)
                    .max(3600),
                Field::new("reason", "Reason", FieldKind::Select)
                    .choices([
                        ("upgrade", "Upgrade"),
                        ("shutdown", "Shutdown"),
                        ("maintenance", "Maintenance"),
                    ])
                    .default_value("upgrade"),
            ],
        )
        .confirm(
            Confirm::new(
                "Drain this master?",
                "Readiness flips to 503, nodes reconnect to the replacement, and the data plane stays up.",
            )
            .confirm_label("Drain")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "access.token.create",
            "Create API token",
            "Create a bearer token for the CLI or automation. It is shown once.",
            "access",
            vec!["auth.write".into()],
            vec![
                Field::new("name", "Token name", FieldKind::String).default_value("cli"),
            ],
        )
        .confirm(
            Confirm::new(
                "Create an API token?",
                "The raw token is displayed once. Store it securely.",
            )
            .confirm_label("Create token"),
        )
        .danger(DangerLevel::Warning),
    ]
}

pub fn find(action_id: &str) -> Option<ActionSpec> {
    specs().into_iter().find(|spec| spec.id == action_id)
}

pub fn manifest(principal: &Principal, now: u64) -> Manifest {
    let actions: Vec<_> = specs()
        .into_iter()
        .filter(|spec| spec.can(principal))
        .collect();
    let mut navigation = vec![
        NavItem {
            id: "overview".into(),
            label: "Overview".into(),
            icon: "dashboard".into(),
            order: 0,
            actions: vec!["server.status".into()],
        },
        NavItem {
            id: "subscriptions".into(),
            label: "Subscriptions".into(),
            icon: "users".into(),
            order: 10,
            actions: vec![
                "subscriptions.list".into(),
                "subscriptions.get".into(),
                "subscriptions.create_empty".into(),
                "subscriptions.activate_quota".into(),
                "subscriptions.activate_roaming".into(),
                "subscriptions.credit".into(),
                "subscriptions.burn".into(),
                "subscriptions.set_devices".into(),
                "subscriptions.assign".into(),
                "subscriptions.unassign".into(),
            ],
        },
        NavItem {
            id: "vouchers".into(),
            label: "Vouchers".into(),
            icon: "ticket".into(),
            order: 20,
            actions: vec!["vouchers.redeem".into()],
        },
        NavItem {
            id: "nodes".into(),
            label: "Nodes".into(),
            icon: "server".into(),
            order: 30,
            actions: vec![
                "nodes.list".into(),
                "nodes.provision".into(),
                "nodes.sync".into(),
                "nodes.revoke".into(),
                "nodes.drain".into(),
            ],
        },
        NavItem {
            id: "jobs".into(),
            label: "Jobs".into(),
            icon: "activity".into(),
            order: 35,
            actions: vec!["jobs.list".into(), "jobs.get".into(), "jobs.replay".into()],
        },
        NavItem {
            id: "access".into(),
            label: "Access".into(),
            icon: "key".into(),
            order: 40,
            actions: vec!["access.token.create".into()],
        },
    ];
    let visible: std::collections::BTreeSet<&str> =
        actions.iter().map(|action| action.id.as_str()).collect();
    for item in &mut navigation {
        item.actions.retain(|id| visible.contains(id.as_str()));
    }
    navigation.retain(|item| !item.actions.is_empty());

    Manifest {
        version: MANIFEST_VERSION,
        generated_at: now,
        principal: principal.clone(),
        navigation,
        actions,
    }
}

pub async fn execute(
    state: &ApiState,
    principal: &Principal,
    action_id: &str,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    match action_id {
        "server.status" => server_status(state, now).await,
        "jobs.list" => list_jobs(state, input).await,
        "jobs.get" => get_job(state, input).await,
        "jobs.replay" => replay_job(state, principal, input, now).await,
        "subscriptions.list" => list_subscriptions(state, input).await,
        "subscriptions.get" => get_subscription(state, input).await,
        "subscriptions.create" => create(state, now).await,
        "subscriptions.create_empty" => create_empty(state, input, now).await,
        "subscriptions.activate_quota" => activate(state, input, now, quota_package(input)?).await,
        "subscriptions.activate_roaming" => {
            activate(state, input, now, roaming_package(input)?).await
        }
        "subscriptions.credit" => credit(state, input, now).await,
        "subscriptions.debit" => debit(state, input, now).await,
        "subscriptions.batch_credit" => batch_credit(state, input, now).await,
        "subscriptions.batch_debit" => batch_debit(state, input, now).await,
        "subscriptions.batch_activate_quota" => {
            batch_activate(state, input, now, quota_package(input)?).await
        }
        "subscriptions.batch_activate_roaming" => {
            batch_activate(state, input, now, roaming_package(input)?).await
        }
        "subscriptions.batch_set_devices" => batch_set_devices(state, input, now).await,
        "subscriptions.batch_assign" => batch_assign(state, input).await,
        "subscriptions.batch_unassign" => batch_unassign(state, input).await,
        "subscriptions.burn" => burn(state, input, now).await,
        "subscriptions.void_package" => void_package(state, input, now).await,
        "subscriptions.set_devices" => set_devices(state, input, now).await,
        "subscriptions.assign" => assign(state, input).await,
        "subscriptions.unassign" => unassign(state, input).await,
        "subscriptions.set_assignments" => set_assignments(state, principal, input, now).await,
        "vouchers.redeem" => redeem(state, input, now).await,
        "nodes.list" => list_nodes(state).await,
        "nodes.provision" => provision_node(state, input, now).await,
        "nodes.sync" => sync_node(state, principal, input, now).await,
        "nodes.revoke" => revoke_node(state, input).await,
        "nodes.drain" => drain(state, input, now).await,
        "access.token.create" => create_token(state, principal, input, now).await,
        _ => Err(ActionError::not_found(format!(
            "unknown action `{action_id}`"
        ))),
    }
}

async fn server_status(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let lifecycle = *state.lifecycle.borrow();
    let db_ok = state.store.ping().await.is_ok();
    let subscriptions = state
        .store
        .count_subscriptions()
        .await
        .map_err(store_error)?;
    let nodes = state.store.count_nodes().await.map_err(store_error)?;
    let jobs = state.store.job_counts().await.map_err(store_error)?;
    Ok(json!({
        "ready": lifecycle == crate::server::LifecycleState::Serving && db_ok,
        "lifecycle": format!("{lifecycle:?}"),
        "database": if db_ok { "ok" } else { "unreachable" },
        "subscriptions": subscriptions,
        "nodes": nodes,
        "jobs": {
            "pending": jobs.get("pending").copied().unwrap_or(0),
            "applied": jobs.get("applied").copied().unwrap_or(0),
            "failed": jobs.get("failed").copied().unwrap_or(0),
        },
        "started_at": state.started_at,
        "now": now,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn list_subscriptions(
    state: &ApiState,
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
            value.parse::<u64>().map_err(|_| {
                ActionError::bad_request("`cursor` is not a valid subscription cursor")
            })
        })
        .transpose()?;
    let page = state
        .store
        .list_subscriptions_page(query, cursor, limit)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "subscriptions": page.items.into_iter().map(|item| json!({
            "subscription_id": item.id,
            "control_version": item.control_version,
            "balance_centi": item.balance_centi,
            "active_package_id": item.active_package_id,
            "remaining_bytes": item.remaining_bytes,
            "packages": item.packages,
            "last_event_at": item.last_event_at,
        })).collect::<Vec<_>>(),
        "next_cursor": page.next_cursor.map(|cursor| cursor.to_string()),
        "total": page.total,
        "query": query,
    }))
}

async fn get_subscription(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let persisted = state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("subscription {id} does not exist")))?;
    let assignments = state.store.nodes_for(id).await.map_err(store_error)?;
    Ok(json!({
        "subscription_id": id,
        "control_version": persisted.control_version,
        "snapshot": persisted.subscription.snapshot(),
        "summary": subscription_json(&persisted.subscription, persisted.control_version),
        "assignments": assignments.iter().map(|node| node.to_string()).collect::<Vec<_>>(),
    }))
}

async fn create(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let id = state
        .store
        .next_subscription_id()
        .await
        .map_err(store_error)?;
    state
        .store
        .insert_subscription(&Subscription::new(id), 1, now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "subscription_id": id, "created": true }))
}

async fn create_empty(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let subscription = Subscription::new(id);
    state
        .store
        .insert_subscription(&subscription, 1, now)
        .await
        .map_err(|error| match error {
            StoreError::Conflict(_) => {
                ActionError::conflict(format!("subscription {id} already exists"))
            }
            other => store_error(other),
        })?;
    Ok(json!({ "subscription_id": id, "created": true }))
}

async fn activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
    package: Package,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let persisted = state
        .store
        .activate(id, package, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("subscription {id} does not exist")))?;
    let package_id = persisted
        .subscription
        .packages()
        .last()
        .map(|package| package.id());
    Ok(json!({
        "subscription_id": id,
        "package_id": package_id,
        "control_version": persisted.control_version,
        "summary": subscription_json(&persisted.subscription, persisted.control_version),
    }))
}

async fn credit(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let centi = get_u64(input, "centi")?;
    let persisted = state
        .store
        .credit(id, centi, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("subscription {id} does not exist")))?;
    Ok(json!({
        "subscription_id": id,
        "credited_centi": centi,
        "balance_centi": persisted.subscription.balance_centi(),
        "control_version": persisted.control_version,
    }))
}

async fn debit(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let centi = get_u64(input, "centi")?;
    let persisted = state
        .store
        .debit(id, centi, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("subscription {id} does not exist")))?;
    Ok(json!({
        "subscription_id": id,
        "debited_centi": centi,
        "balance_centi": persisted.subscription.balance_centi(),
        "control_version": persisted.control_version,
    }))
}

async fn batch_credit(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let centi = get_u64(input, "centi")?;
    let changed = state
        .store
        .batch_credit(&ids, centi, now)
        .await
        .map_err(store_error)?;
    Ok(batch_json(&changed))
}

async fn batch_debit(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let centi = get_u64(input, "centi")?;
    let changed = state
        .store
        .batch_debit(&ids, centi, now)
        .await
        .map_err(store_error)?;
    Ok(batch_json(&changed))
}

async fn batch_activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
    package: Package,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let changed = state
        .store
        .batch_activate(&ids, package, now)
        .await
        .map_err(store_error)?;
    Ok(batch_json(&changed))
}

async fn batch_set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let devices = u32::try_from(get_u64(input, "devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let changed = state
        .store
        .batch_set_active_devices(&ids, devices, now)
        .await
        .map_err(store_error)?;
    Ok(batch_json(&changed))
}

async fn batch_assign(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let node_id = get_id(input, "node_id")?;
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

async fn batch_unassign(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let ids = subscription_ids(input)?;
    let node_id = get_id(input, "node_id")?;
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

fn batch_json(changed: &[PersistedSubscription]) -> Value {
    json!({
        "applied": changed.len(),
        "subscription_ids": changed.iter().map(|item| item.id).collect::<Vec<_>>(),
    })
}

fn subscription_ids(input: &Map<String, Value>) -> Result<Vec<u64>, ActionError> {
    let value = input
        .get("subscriptions")
        .ok_or_else(|| ActionError::bad_request("`subscriptions` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`subscriptions` must be an array of ids"))?;
    if array.is_empty() {
        return Err(ActionError::bad_request("select at least one subscription"));
    }
    if array.len() > 1000 {
        return Err(ActionError::bad_request(
            "at most 1000 subscriptions per batch",
        ));
    }
    let mut ids = array
        .iter()
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| ActionError::bad_request("subscription ids must be integers"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

async fn burn(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let package_id = get_u64(input, "package_id")?;
    let persisted = state
        .store
        .burn(id, package_id, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| {
            ActionError::conflict(format!(
                "package {package_id} on subscription {id} is not burnable or is already spent"
            ))
        })?;
    Ok(json!({
        "subscription_id": id,
        "package_id": package_id,
        "burned": true,
        "control_version": persisted.control_version,
    }))
}

async fn void_package(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let package_id = get_u64(input, "package_id")?;
    let persisted = state
        .store
        .void_package(id, package_id, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| {
            ActionError::conflict(format!(
                "package {package_id} on subscription {id} is already spent"
            ))
        })?;
    Ok(json!({
        "subscription_id": id,
        "package_id": package_id,
        "voided": true,
        "control_version": persisted.control_version,
    }))
}

async fn set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let devices = u32::try_from(get_u64(input, "devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let persisted = state
        .store
        .set_active_devices(id, devices, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("subscription {id} does not exist")))?;
    Ok(json!({
        "subscription_id": id,
        "devices": devices,
        "control_version": persisted.control_version,
    }))
}

async fn assign(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let subscription_id = get_u64(input, "subscription_id")?;
    if state
        .store
        .load_subscription(subscription_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "subscription {subscription_id} does not exist"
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

async fn unassign(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let subscription_id = get_u64(input, "subscription_id")?;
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

async fn list_jobs(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let status = input
        .get("status")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && *value != "all");
    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
    let cursor = input.get("cursor").and_then(Value::as_u64);
    let (jobs, next_cursor) = state
        .store
        .list_jobs(status, limit, cursor)
        .await
        .map_err(store_error)?;
    let counts = state.store.job_counts().await.map_err(store_error)?;
    Ok(json!({
        "jobs": jobs.iter().map(job_json).collect::<Vec<_>>(),
        "counts": {
            "pending": counts.get("pending").copied().unwrap_or(0),
            "applied": counts.get("applied").copied().unwrap_or(0),
            "failed": counts.get("failed").copied().unwrap_or(0),
        },
        "next_cursor": next_cursor,
    }))
}

async fn get_job(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let job_id = get_u64(input, "job_id")?;
    let job = state
        .store
        .get_job(job_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("job {job_id} does not exist")))?;
    let logs = state.store.job_logs(job_id).await.map_err(store_error)?;
    Ok(json!({
        "job": job_json(&job),
        "logs": logs.iter().map(job_log_json).collect::<Vec<_>>(),
    }))
}

async fn replay_job(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let job_id = get_u64(input, "job_id")?;
    let job = state
        .store
        .replay_job(job_id, &principal.username, now)
        .await
        .map_err(store_error)?;
    let Some(job) = job else {
        return match state.store.get_job(job_id).await.map_err(store_error)? {
            Some(_) => Err(ActionError::conflict(format!(
                "job {job_id} is not finished and cannot be replayed"
            ))),
            None => Err(ActionError::not_found(format!(
                "job {job_id} does not exist"
            ))),
        };
    };
    kick_jobs(state, now);
    Ok(json!({ "job": job_json(&job) }))
}

async fn sync_node(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    if state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    let job = state
        .store
        .enqueue_job(
            "node.sync",
            json!({ "node_id": node_id.to_string() }),
            Some(&principal.username),
            now,
        )
        .await
        .map_err(store_error)?;
    kick_jobs(state, now);
    Ok(json!({
        "node_id": node_id.to_string(),
        "job": job_json(&job),
    }))
}

async fn set_assignments(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = get_u64(input, "subscription_id")?;
    let node_ids = get_node_ids(input)?;
    if state
        .store
        .load_subscription(subscription_id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!(
            "subscription {subscription_id} does not exist"
        )));
    }
    for node_id in &node_ids {
        if state
            .store
            .node_revoked(*node_id)
            .await
            .map_err(store_error)?
            .is_none()
        {
            return Err(ActionError::not_found(format!(
                "node {node_id} does not exist"
            )));
        }
    }

    let job = state
        .store
        .enqueue_job(
            "assignment.set",
            json!({
                "subscription_id": subscription_id,
                "node_ids": node_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }),
            Some(&principal.username),
            now,
        )
        .await
        .map_err(store_error)?;
    kick_jobs(state, now);
    Ok(json!({
        "subscription_id": subscription_id,
        "job": job_json(&job),
    }))
}

fn kick_jobs(state: &ApiState, now: u64) {
    let store = state.store.clone();
    tokio::spawn(async move {
        let _ = store.process_jobs(now).await;
    });
}

fn job_json(job: &Job) -> Value {
    json!({
        "job_id": job.id,
        "kind": job.kind,
        "payload": job.payload,
        "status": job.status,
        "attempts": job.attempts,
        "replay_count": job.replay_count,
        "error": job.error,
        "result": job.result,
        "requested_by": job.requested_by,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "finished_at": job.finished_at,
        "updated_at": job.updated_at,
    })
}

fn job_log_json(log: &JobLog) -> Value {
    json!({
        "log_id": log.id,
        "level": log.level,
        "message": log.message,
        "context": log.context,
        "created_at": log.created_at,
    })
}

fn get_node_ids(input: &Map<String, Value>) -> Result<Vec<sheed_id::Id>, ActionError> {
    let value = input
        .get("node_ids")
        .ok_or_else(|| ActionError::bad_request("`node_ids` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`node_ids` must be an array of node ULIDs"))?;
    if array.len() > 1000 {
        return Err(ActionError::bad_request(
            "`node_ids` may contain at most 1000 nodes",
        ));
    }
    let mut ids = std::collections::BTreeSet::new();
    for value in array {
        let text = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request("`node_ids` must contain strings"))?;
        let id = sheed_id::parse(text).map_err(|_| {
            ActionError::bad_request(
                "`node_ids` entries must be 26-character machine-appointed ULIDs",
            )
        })?;
        ids.insert(id);
    }
    Ok(ids.into_iter().collect())
}

async fn redeem(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let token = get_str(input, "token")?;
    let target_name = get_str(input, "target")?;
    let target =
        match target_name {
            "bootstrap" => RedeemTarget::Bootstrap,
            "topup" => RedeemTarget::TopUp(get_u64(input, "subscription_id").map_err(|_| {
                ActionError::bad_request("subscription_id is required for a top-up")
            })?),
            other => {
                return Err(ActionError::bad_request(format!(
                    "invalid target `{other}`"
                )));
            }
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
    Ok(json!({
        "outcome": outcome,
        "subscription_id": result.subscription_id,
        "control_version": result.control_version,
        "summary": subscription_json(&result.subscription, result.control_version),
    }))
}

async fn list_nodes(state: &ApiState) -> Result<Value, ActionError> {
    let nodes = state.store.list_nodes().await.map_err(store_error)?;
    Ok(json!({
        "nodes": nodes.into_iter().map(|node| json!({
            "node_id": node.id.to_string(),
            "revoked": node.revoked,
            "created_at": node.created_at,
            "last_seen_at": node.last_seen_at,
            "cert_fingerprint": node.cert_fingerprint,
        })).collect::<Vec<_>>()
    }))
}

async fn provision_node(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let token = get_str(input, "token")?;
    let fingerprint_hex = get_str(input, "cert_fingerprint")?;
    let bytes = hex::decode(fingerprint_hex)
        .map_err(|_| ActionError::bad_request("cert_fingerprint is not valid hex"))?;
    let fingerprint: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ActionError::bad_request("cert_fingerprint must be 32 bytes"))?;
    state
        .store
        .upsert_node(node_id, token, fingerprint, now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "node_id": node_id, "provisioned": true }))
}

async fn revoke_node(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let revoked = input
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let found = state
        .store
        .set_node_revoked(node_id, revoked)
        .await
        .map_err(store_error)?;
    if !found {
        return Err(ActionError::not_found(format!(
            "node {node_id} does not exist"
        )));
    }
    Ok(json!({ "node_id": node_id, "revoked": revoked }))
}

async fn drain(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let handle = state
        .server
        .as_ref()
        .ok_or_else(|| ActionError::unavailable("control server is not attached to the API"))?;
    let seconds = input
        .get("deadline_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    let deadline = now.saturating_add(seconds);
    let reason = match get_str(input, "reason")? {
        "upgrade" => DrainReason::Upgrade,
        "shutdown" => DrainReason::Shutdown,
        "maintenance" => DrainReason::Maintenance,
        other => {
            return Err(ActionError::bad_request(format!(
                "invalid reason `{other}`"
            )));
        }
    };
    handle
        .drain(deadline, reason)
        .await
        .map_err(|error| ActionError::internal(error.to_string()))?;
    Ok(json!({
        "draining": true,
        "deadline": deadline,
        "reason": format!("{reason:?}"),
    }))
}

async fn create_token(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = input.get("name").and_then(Value::as_str).unwrap_or("cli");
    let token = state
        .store
        .create_api_token(principal.user_id, name, now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "token": token, "name": name, "shown_once": true }))
}

fn subscription_json(subscription: &Subscription, control_version: i64) -> Value {
    json!({
        "subscription_id": subscription.id(),
        "control_version": control_version,
        "balance_centi": subscription.balance_centi(),
        "active_package_id": subscription.active().map(|package| package.id()),
        "remaining_bytes": subscription.estimated_remaining_bytes(),
        "packages": subscription.packages().len(),
        "last_event_at": subscription.last_event_at(),
    })
}

fn get_str<'a>(input: &'a Map<String, Value>, name: &str) -> Result<&'a str, ActionError> {
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))
}

fn get_id(input: &Map<String, Value>, name: &str) -> Result<sheed_id::Id, ActionError> {
    let value = input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))?;
    sheed_id::parse(value).map_err(|_| {
        ActionError::bad_request(format!(
            "`{name}` must be a 26-character machine-appointed ULID"
        ))
    })
}

fn get_u64(input: &Map<String, Value>, name: &str) -> Result<u64, ActionError> {
    let value = input.get(name).and_then(Value::as_u64).ok_or_else(|| {
        ActionError::bad_request(format!("`{name}` must be a non-negative integer"))
    })?;
    Ok(value)
}

fn store_error(error: StoreError) -> ActionError {
    match error {
        StoreError::UnknownSubscription(id) => {
            ActionError::not_found(format!("subscription {id} does not exist"))
        }
        StoreError::Billing(error) => billing_action_error(error),
        other => {
            eprintln!("sheed-api store error: {other}");
            ActionError::internal("internal storage error")
        }
    }
}

fn billing_action_error(error: sheed_billing::BillingError) -> ActionError {
    use sheed_billing::BillingError;
    match error {
        BillingError::InsufficientBalance => ActionError::bad_request("insufficient balance"),
        BillingError::NotBurnable => ActionError::conflict("package is not burnable"),
        BillingError::ClockWentBackwards => ActionError::conflict("clock moved backwards"),
        BillingError::Overflow => ActionError::bad_request("arithmetic overflow"),
        other => ActionError::bad_request(format!("billing error: {other}")),
    }
}

fn action_billing_error(error: sheed_billing::BillingError) -> ActionError {
    use sheed_billing::BillingError;
    match error {
        BillingError::Token(error) => ActionError::bad_request(format!("invalid voucher: {error}")),
        BillingError::TokenMismatch => ActionError::conflict("voucher order mismatch"),
        BillingError::RedeemedElsewhere => {
            ActionError::conflict("voucher already belongs to another subscription")
        }
        BillingError::ClaimWindowTooLong => {
            ActionError::bad_request("voucher claim window is too long")
        }
        BillingError::AlreadyRedeemed => ActionError::conflict("voucher already redeemed"),
        other => ActionError::bad_request(format!("voucher rejected: {other}")),
    }
}
