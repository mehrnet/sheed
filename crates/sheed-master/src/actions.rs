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
use sheed_billing::{Amount, Quota, Schedule, Subscription};
use sheed_control::DrainReason;
use sheed_store::{
    InboundInput, InboundUserInput, Job, JobLog, JournalAppend, JournalEntry, JournalFilter,
    NotificationCursor, NotificationFilter, NotificationInput, OutboundInput,
    PersistedSubscription, RedeemOutcome, RedeemTarget, StoreError, UserTemplateInput,
};

use crate::api::{ApiState, redacted_value};

mod account;
mod api_keys;
mod batch;
mod mfa;
mod overage;
mod panel;
mod subscription_pages;
mod trojan;

#[derive(Debug, Clone)]
pub struct ActionError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    /// True when a capability or data-range policy check rejected the caller.
    /// The HTTP layer journals these as explicit authorization denials without
    /// treating ordinary missing rows as security events.
    pub denied: bool,
}

impl ActionError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            denied: false,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "not_found", message)
    }

    /// Hidden not-found used by authorization checks so callers cannot probe
    /// whether a foreign row exists.
    pub fn denied_not_found(message: impl Into<String>) -> Self {
        Self {
            denied: true,
            ..Self::new(404, "not_found", message)
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "forbidden", message)
    }

    pub fn denied_forbidden(message: impl Into<String>) -> Self {
        Self {
            denied: true,
            ..Self::new(403, "forbidden", message)
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, "conflict", message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "unavailable", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "internal", message)
    }
}

fn sub_id() -> Field {
    Field::new("subscription_id", "User ID", FieldKind::Integer)
        .required()
        .min(0)
}

fn multi_sub_id() -> Field {
    Field::new("subscriptions", "Users", FieldKind::Json)
        .required()
        .advanced()
        .description("JSON array of user ids (1–1000).")
}

fn schedule_field() -> Field {
    Field::new("schedule", "Daily window (JSON)", FieldKind::Json)
        .description(
            "Optional: {\"tz_offset_15m\":14,\"days\":127,\"start_slot\":8,\"end_slot\":28}. \
             Omit for an all-day package.",
        )
        .advanced()
}

fn data_quota(input: &Map<String, Value>) -> Result<Quota, ActionError> {
    let gb = get_u64(input, "gb")?;
    let gb = u32::try_from(gb).map_err(|_| ActionError::bad_request("gb is too large"))?;
    build_quota(input, Amount::Quota { gb })
}

fn roaming_quota(input: &Map<String, Value>) -> Result<Quota, ActionError> {
    let rate = get_u64(input, "centi_per_gb")?;
    let rate =
        u32::try_from(rate).map_err(|_| ActionError::bad_request("centi_per_gb is too large"))?;
    build_quota(input, Amount::Roaming { centi_per_gb: rate })
}

fn build_quota(input: &Map<String, Value>, amount: Amount) -> Result<Quota, ActionError> {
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
    Ok(Quota {
        amount,
        schedule,
        duration_h,
        device_limit,
        priority,
        burnable,
    })
}

fn overview_specs() -> Vec<ActionSpec> {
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
        .result("Lifecycle, readiness, user/node counts, version."),
        ActionSpec::new(
            "notifications.list",
            "List notifications",
            "Read panel-admin and subscription-user notifications.",
            "overview",
            Vec::new(),
            vec![
                Field::new("scope", "Scope", FieldKind::Select)
                    .choices([
                        ("all", "All"),
                        ("panel", "Panel admins"),
                        ("subscription", "Subscription users"),
                    ])
                    .default_value("all"),
                Field::new("kind", "Kind", FieldKind::String),
                Field::new("severity", "Severity", FieldKind::Select).choices([
                    ("info", "Info"),
                    ("warn", "Warn"),
                    ("error", "Error"),
                ]),
                Field::new("unread", "Unread only", FieldKind::Boolean).default_value(false),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(100)
                    .min(1)
                    .max(200),
                Field::new("cursor", "Cursor", FieldKind::String)
                    .description("Opaque page cursor from a previous response.")
                    .advanced(),
            ],
        )
        .safe()
        .result("Notifications, an unread count, and a next cursor."),
        ActionSpec::new(
            "notifications.read",
            "Mark notification read",
            "Mark one notification as read for the current user.",
            "overview",
            Vec::new(),
            vec![
                Field::new("notification_id", "Notification ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .result("The read notification id."),
        ActionSpec::new(
            "notifications.ack",
            "Acknowledge notification",
            "Acknowledge one notification for the current user.",
            "overview",
            Vec::new(),
            vec![
                Field::new("notification_id", "Notification ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .result("The acknowledged notification id."),
        ActionSpec::new(
            "notifications.read_all",
            "Mark all read",
            "Mark every panel-admin notification as read.",
            "overview",
            Vec::new(),
            Vec::new(),
        )
        .safe()
        .result("The number of notifications marked read."),
        ActionSpec::new(
            "notifications.hooks",
            "List notification hooks",
            "List configured outbound notification webhooks.",
            "overview",
            vec!["audit.read".into()],
            vec![
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(100)
                    .min(1)
                    .max(500),
            ],
        )
        .safe()
        .result("Configured notification hooks."),
        ActionSpec::new(
            "notifications.hook.create",
            "Create notification hook",
            "Add an outbound webhook for panel-admin or subscription-user notifications.",
            "overview",
            vec!["system.write".into()],
            vec![
                Field::new("scope", "Scope", FieldKind::Select)
                    .choices([
                        ("panel", "Panel admins"),
                        ("subscription", "Subscription users"),
                        ("all", "All"),
                    ])
                    .default_value("all"),
                Field::new("kind", "Kind", FieldKind::String),
                Field::new("url", "URL", FieldKind::String).required(),
                Field::new("secret", "Signing secret", FieldKind::Secret),
            ],
        )
        .result("The created notification hook."),
        ActionSpec::new(
            "notifications.hook.delete",
            "Delete notification hook",
            "Remove an outbound notification webhook.",
            "overview",
            vec!["system.write".into()],
            vec![
                Field::new("hook_id", "Hook ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .result("The deleted notification hook id."),
        ActionSpec::new(
            "notifications.send",
            "Send notification",
            "Create a notification for all panel admins or one subscription user.",
            "overview",
            vec!["system.write".into()],
            vec![
                Field::new("scope", "Scope", FieldKind::Select)
                    .choices([
                        ("panel", "Panel admins"),
                        ("subscription", "Subscription user"),
                    ])
                    .default_value("panel"),
                Field::new("subscription_id", "User ID", FieldKind::Integer).advanced(),
                Field::new("kind", "Kind", FieldKind::String).default_value("custom"),
                Field::new("severity", "Severity", FieldKind::Select)
                    .choices([("info", "Info"), ("warn", "Warn"), ("error", "Error")])
                    .default_value("info"),
                Field::new("title", "Title", FieldKind::String).required(),
                Field::new("body", "Body", FieldKind::Text),
                Field::new("context", "Context (JSON)", FieldKind::Json).advanced(),
            ],
        )
        .result("The created notification."),
    ]
}

fn logs_specs_1() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "jobs.list",
            "List jobs",
            "List queued, applied, and failed fleet jobs.",
            "logs",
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
            "logs",
            vec!["system.read".into()],
            vec![
                Field::new("job_id", "Job ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .audit_read()
        .result("Job detail and ordered log entries."),
        ActionSpec::new(
            "jobs.replay",
            "Replay job",
            "Reset a finished job to pending and run it again.",
            "logs",
            vec!["system.write".into()],
            vec![
                Field::new("job_id", "Job ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .result("The replayed job."),
        ActionSpec::new(
            "journal.list",
            "List journal",
            "Read the unified action, job, schedule, backup, and system journal.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("source", "Source", FieldKind::Select)
                    .choices([
                        ("all", "All"),
                        ("job", "Jobs"),
                        ("action", "Actions"),
                        ("schedule", "Schedules"),
                        ("backup", "Backups"),
                        ("system", "System"),
                        ("security", "Security"),
                        ("node", "Nodes"),
                        ("alert", "Alerts"),
                    ])
                    .default_value("all"),
                Field::new("level", "Level", FieldKind::Select)
                    .choices([
                        ("all", "All"),
                        ("trace", "Trace"),
                        ("debug", "Debug"),
                        ("info", "Info"),
                        ("warn", "Warn"),
                        ("error", "Error"),
                    ])
                    .default_value("all"),
                Field::new("query", "Search", FieldKind::String)
                    .description("Match the message or structured context."),
                Field::new("actor", "Actor", FieldKind::String),
                Field::new("sources", "Sources (comma-separated)", FieldKind::String).advanced(),
                Field::new("levels", "Levels (comma-separated)", FieldKind::String).advanced(),
                Field::new("source_id", "Exact source ID", FieldKind::String).advanced(),
                Field::new("actor_ip", "Actor IP", FieldKind::String).advanced(),
                Field::new("context", "Context contains (JSON)", FieldKind::Json).advanced(),
                Field::new("full_text", "Full-text search", FieldKind::Boolean)
                    .default_value(false),
                Field::new("sort", "Sort", FieldKind::Select)
                    .choices([("desc", "Newest first"), ("asc", "Oldest first")])
                    .default_value("desc"),
                Field::new("request_id", "Request ID", FieldKind::String).advanced(),
                Field::new("since", "Since (Unix seconds)", FieldKind::Integer).advanced(),
                Field::new("until", "Until (Unix seconds)", FieldKind::Integer).advanced(),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(100)
                    .min(1)
                    .max(500),
                Field::new("cursor", "Cursor", FieldKind::Integer).advanced(),
            ],
        )
        .safe()
        .result("Newest-first journal entries with source/error counts and a next cursor."),
        ActionSpec::new(
            "journal.export",
            "Export journal",
            "Export filtered journal entries as JSON Lines or CSV.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("format", "Format", FieldKind::Select)
                    .choices([("jsonl", "JSON Lines"), ("csv", "CSV")])
                    .default_value("jsonl"),
                Field::new("scope", "Scope", FieldKind::Select)
                    .choices([("hot", "Hot"), ("archive", "Archive"), ("all", "All")])
                    .default_value("hot"),
                Field::new("ids", "Selected entry IDs", FieldKind::Json).advanced(),
                Field::new("source", "Source", FieldKind::String).advanced(),
                Field::new("level", "Level", FieldKind::String).advanced(),
                Field::new("query", "Search", FieldKind::String).advanced(),
                Field::new("actor", "Actor", FieldKind::String).advanced(),
                Field::new("sources", "Sources (comma-separated)", FieldKind::String).advanced(),
                Field::new("levels", "Levels (comma-separated)", FieldKind::String).advanced(),
                Field::new("source_id", "Exact source ID", FieldKind::String).advanced(),
                Field::new("actor_ip", "Actor IP", FieldKind::String).advanced(),
                Field::new("context", "Context contains (JSON)", FieldKind::Json).advanced(),
                Field::new("full_text", "Full-text search", FieldKind::Boolean)
                    .default_value(false),
                Field::new("sort", "Sort", FieldKind::Select)
                    .choices([("desc", "Newest first"), ("asc", "Oldest first")])
                    .default_value("desc"),
                Field::new("request_id", "Request ID", FieldKind::String).advanced(),
                Field::new("since", "Since (Unix seconds)", FieldKind::Integer).advanced(),
                Field::new("until", "Until (Unix seconds)", FieldKind::Integer).advanced(),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(1000)
                    .min(1)
                    .max(10000),
            ],
        )
        .safe()
        .audit_read()
        .result("A downloadable journal export."),
        ActionSpec::new(
            "journal.archive",
            "Browse archive",
            "Read archived journal entries older than the hot retention window.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("source", "Source", FieldKind::String),
                Field::new("level", "Level", FieldKind::String),
                Field::new("query", "Search", FieldKind::String),
                Field::new("actor", "Actor", FieldKind::String),
                Field::new("sources", "Sources (comma-separated)", FieldKind::String).advanced(),
                Field::new("levels", "Levels (comma-separated)", FieldKind::String).advanced(),
                Field::new("source_id", "Exact source ID", FieldKind::String).advanced(),
                Field::new("actor_ip", "Actor IP", FieldKind::String).advanced(),
                Field::new("context", "Context contains (JSON)", FieldKind::Json).advanced(),
                Field::new("full_text", "Full-text search", FieldKind::Boolean)
                    .default_value(false),
                Field::new("sort", "Sort", FieldKind::Select)
                    .choices([("desc", "Newest first"), ("asc", "Oldest first")])
                    .default_value("desc"),
                Field::new("request_id", "Request ID", FieldKind::String).advanced(),
                Field::new("since", "Since (Unix seconds)", FieldKind::Integer).advanced(),
                Field::new("until", "Until (Unix seconds)", FieldKind::Integer).advanced(),
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(100)
                    .min(1)
                    .max(500),
                Field::new("cursor", "Cursor", FieldKind::Integer).advanced(),
            ],
        )
        .safe()
        .audit_read()
        .result("Archived entries, archive counts, and a next cursor."),
        ActionSpec::new(
            "journal.verify",
            "Verify journal chain",
            "Recompute the tamper-evident hash chain and report the first broken entry.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("include_archive", "Include archive", FieldKind::Boolean)
                    .default_value(false),
                Field::new("limit", "Batch size", FieldKind::Integer)
                    .default_value(1000)
                    .min(1)
                    .max(10000),
                Field::new("cursor", "Cursor", FieldKind::Integer).advanced(),
                Field::new("after_hash", "After hash", FieldKind::String).advanced(),
            ],
        )
        .safe()
        .audit_read()
        .result("Chain length, validity, and first broken entry id."),
        ActionSpec::new(
            "journal.checkpoint",
            "Create checkpoint",
            "Sign the current journal chain head for external anchoring.",
            "logs",
            vec!["system.write".into()],
            Vec::new(),
        )
        .result("A signed journal checkpoint."),
    ]
}

fn logs_specs_2() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "journal.checkpoints",
            "List checkpoints",
            "List signed journal checkpoints.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(50)
                    .min(1)
                    .max(500),
            ],
        )
        .safe()
        .audit_read()
        .result("Recent signed checkpoints."),
        ActionSpec::new(
            "journal.prune",
            "Prune journal",
            "Archive and delete journal entries older than the retention window.",
            "logs",
            vec!["system.write".into()],
            vec![
                Field::new("retention_days", "Retention (days)", FieldKind::Integer)
                    .default_value(30)
                    .min(1)
                    .max(3650),
                Field::new("max_rows", "Maximum hot rows", FieldKind::Integer)
                    .default_value(0)
                    .min(0)
                    .max(100000000),
            ],
        )
        .confirm(
            Confirm::new(
                "Prune the journal?",
                "Rows older than the retention window are copied to the archive and removed from the hot table.",
            )
            .confirm_label("Prune journal"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "alerts.list",
            "List alerts",
            "Read alert state and recent alert journal entries.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("limit", "Limit", FieldKind::Integer)
                    .default_value(100)
                    .min(1)
                    .max(500),
            ],
        )
        .safe()
        .result("Alert states and recent alert entries."),
        ActionSpec::new(
            "alerts.ack",
            "Acknowledge alert",
            "Mark an alert rule as acknowledged.",
            "logs",
            vec!["system.write".into()],
            vec![
                Field::new("rule", "Rule", FieldKind::String).required(),
            ],
        )
        .result("The acknowledged alert rule."),
        ActionSpec::new(
            "journal.get",
            "Get journal entry",
            "Read one journal entry by id, including archived entries.",
            "logs",
            vec!["audit.read".into()],
            vec![
                Field::new("id", "Entry ID", FieldKind::Integer)
                    .required()
                    .min(1),
            ],
        )
        .safe()
        .result("A journal entry."),
        ActionSpec::new(
            "system.backup",
            "Back up database",
            "Run pg_dump and record the backup in the journal.",
            "logs",
            vec!["backups.write".into()],
            vec![
                Field::new("label", "Label", FieldKind::String)
                    .description("Optional label included in the journal entry."),
            ],
        )
        .confirm(
            Confirm::new(
                "Run a database backup?",
                "pg_dump writes a custom-format dump to the configured backup directory.",
            )
            .confirm_label("Run backup"),
        )
        .danger(DangerLevel::Warning),
    ]
}

fn subscriptions_specs_1() -> Vec<ActionSpec> {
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
            "Create a user with no packages and zero balance.",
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
            "Create a user with optional name, balance, and starter package.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("name", "Name", FieldKind::String)
                    .description("Optional display name."),
                Field::new("template_id", "User template", FieldKind::String)
                    .description(
                        "Optional user template to issue as a package. The template defines access and default quota terms.",
                    ),
                Field::new("balance_centi", "Starting balance", FieldKind::Integer)
                    .default_value(0)
                    .min(0)
                    .description("Enter centi units: 100 centi = 1.00 credit."),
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
        .result("The created user id, balance, and optional package."),
        ActionSpec::new(
            "subscriptions.activate_quota",
            "Add quota",
            "Activate an all-day or windowed prepaid quota under a package.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("package_id", "Package ID (optional)", FieldKind::String)
                    .description("Package that owns this quota. Omit for an account-level top-up."),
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
            "Activate a per-GiB pass that drains the shared user balance.",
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
            "Add centi-units to the user balance.",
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
            "Remove centi-units from the user balance.",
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

fn subscriptions_specs_2() -> Vec<ActionSpec> {
    vec![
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
            "subscriptions.batch_credit",
            "Credit selected users",
            "Add centi-units to every selected user in one transaction.",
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
                "Credit the selected users?",
                "Every selected balance changes immediately and atomically.",
            )
            .confirm_label("Credit all"),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "subscriptions.batch_debit",
            "Debit selected users",
            "Remove centi-units from every selected user in one transaction.",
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
                "Debit the selected users?",
                "The whole batch is rejected if any balance would go below zero.",
            )
            .confirm_label("Debit all"),
        )
        .danger(DangerLevel::Warning),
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
            "subscriptions.batch_activate_roaming",
            "Activate roaming pass on selected",
            "Add the same roaming quota to every selected user.",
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
            "Activate a roaming pass on the selected users?",
            "This adds a new balance-funded quota to every selected user.",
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

fn subscriptions_specs_3() -> Vec<ActionSpec> {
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
            "Read a user's fwmark, packages, quotas, allowed inbounds/outbounds, and routes.",
            "subscriptions",
            vec!["subscriptions.read".into()],
            vec![sub_id()],
        )
        .safe()
        .audit_read()
        .result("Packages, quotas, and route plan."),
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
            "subscriptions.add_package",
            "Add package",
            "Issue a user template to this user with its own quota, subscription URL, and automatic assignment to the nodes that serve its inbounds.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("template_id", "Template ID", FieldKind::String)
                    .required()
                    .description("User template to issue to this package."),
            ],
        )
        .confirm(
            Confirm::new(
                "Add this package?",
                "The package gets its own quota and public subscription URL.",
            )
            .confirm_label("Add")
            .danger(DangerLevel::Warning),
        )
        .result("Package and its subscription URL."),
        ActionSpec::new(
            "subscriptions.rotate_package_token",
            "Rotate package URL",
            "Generate a new bearer token for one package's public subscription URL.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![Field::new("package_id", "Package ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Rotate this package URL?",
                "The old URL stops working immediately. Clients must import the new URL.",
            )
            .confirm_label("Rotate")
            .danger(DangerLevel::Warning),
        )
        .result("Package and its new subscription URL."),
        ActionSpec::new(
            "subscriptions.revoke_package",
            "Revoke package",
            "Revoke one package and invalidate its subscription URL.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![Field::new("package_id", "Package ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Revoke this package?",
                "The package's access is removed and its subscription URL stops working.",
            )
            .confirm_label("Revoke")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
        ActionSpec::new(
            "subscriptions.set_access",
            "Set direct access",
            "Replace explicit inbound and outbound access for this user.",
            "subscriptions",
            vec!["subscriptions.write".into()],
            vec![
                sub_id(),
                Field::new("inbound_ids", "Inbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of inbound IDs."),
                Field::new("outbound_ids", "Outbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of outbound IDs."),
            ],
        )
        .result("Updated access and quotas."),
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

fn vouchers_specs() -> Vec<ActionSpec> {
    vec![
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
                    "User ID (top-up only)",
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
    ]
}

fn nodes_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "nodes.list",
            "List nodes",
            "List registered nodes and their revocation state.",
            "nodes",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe()
        .audit_read(),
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
            "nodes.enroll",
            "Enroll node",
            "Issue a node certificate from the panel CA and write a one-time enrollment bundle.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("address", "Public address", FieldKind::String)
                    .description("Optional advertised address used in client links."),
                Field::new("dns_names", "Extra DNS names (JSON)", FieldKind::Json)
                    .description("Optional JSON array of extra certificate SANs."),
            ],
        )
        .confirm(
            Confirm::new(
                "Issue a node certificate?",
                "This writes a private key and token bundle on the panel. Copy it to the node and keep it private.",
            )
            .confirm_label("Issue"),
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
            "nodes.set_address",
            "Set node address",
            "Set the public host clients dial for configs generated from this node.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String).required(),
                Field::new("address", "Address", FieldKind::String)
                    .description("Hostname or IP; empty clears it."),
            ],
        )
        .result("Updated node."),
        ActionSpec::new(
            "nodes.set_location",
            "Set node location",
            "Set the country/city label shown for this node's exit profiles.",
            "nodes",
            vec!["nodes.write".into()],
            vec![
                Field::new("node_id", "Node ID", FieldKind::String).required(),
                Field::new("display_name", "Display name", FieldKind::String)
                    .description("For example `Finland · Helsinki`; empty clears it."),
                Field::new("country", "Country code", FieldKind::String)
                    .description("ISO 3166-1 alpha-2, for example `FI`."),
                Field::new("country_name", "Country name", FieldKind::String)
                    .description("For example `Finland`."),
            ],
        )
        .result("Updated node."),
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
    ]
}

fn outbounds_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "outbounds.list",
            "List outbounds",
            "List panel-owned egress targets and their node assignments.",
            "outbounds",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Outbound summaries."),
        ActionSpec::new(
            "outbounds.get",
            "Outbound details",
            "Read one outbound with its settings and assigned nodes.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![Field::new("outbound_id", "Outbound ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("Outbound definition and assigned nodes."),
        ActionSpec::new(
            "outbounds.import",
            "Import outbound",
            "Create or fully replace an egress target and assign it to nodes.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("outbound_id", "Outbound ID", FieldKind::String)
                    .advanced()
                    .description("Existing outbound to replace; omit to create a new one."),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("protocol", "Protocol", FieldKind::Select)
                    .choices([
                        ("direct", "Direct"),
                        ("wireguard", "WireGuard"),
                        ("amneziawg", "AmneziaWG"),
                        ("openvpn", "OpenVPN"),
                        ("l2tp", "L2TP"),
                    ])
                    .default_value("direct"),
                Field::new("settings", "Settings (JSON)", FieldKind::Json).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this outbound?",
                "The full outbound definition and node assignments are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "outbounds.assign",
            "Assign outbound",
            "Replace the nodes that receive an outbound.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("outbound_id", "Outbound ID", FieldKind::String).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
            ],
        )
        .result("Updated outbound."),
        ActionSpec::new(
            "outbounds.set_enabled",
            "Enable or disable outbound",
            "Turn an egress target on or off on all assigned nodes.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("outbound_id", "Outbound ID", FieldKind::String).required(),
                Field::new("enabled", "Enabled", FieldKind::Boolean).required(),
            ],
        )
        .result("Updated outbound."),
        ActionSpec::new(
            "outbounds.delete",
            "Delete outbound",
            "Remove an outbound and clear subscription routes that use it.",
            "outbounds",
            vec!["nodes.write".into()],
            vec![Field::new("outbound_id", "Outbound ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this outbound?",
                "Routes that use this outbound are removed. Assigned nodes sync immediately.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}

fn user_templates_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "user_templates.list",
            "List user templates",
            "List reusable templates of inbounds and outbounds.",
            "user_templates",
            vec!["subscriptions.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("User template summaries."),
        ActionSpec::new(
            "user_templates.get",
            "User template details",
            "Read one user template with its allowed inbounds and outbounds.",
            "user_templates",
            vec!["subscriptions.read".into()],
            vec![Field::new("template_id", "Template ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("User template definition and access sets."),
        ActionSpec::new(
            "user_templates.import",
            "Import user template",
            "Create or fully replace a user template and its access bundles.",
            "user_templates",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("template_id", "Template ID", FieldKind::String).advanced(),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("description", "Description", FieldKind::Text),
                Field::new("quota_gb", "Quota (GiB)", FieldKind::Integer)
                    .default_value(0)
                    .description("Data allowance in GiB; 0 means access-only."),
                Field::new("duration_h", "Validity (hours)", FieldKind::Integer)
                    .default_value(0)
                    .description("Default validity in hours; 0 means no default."),
                Field::new("device_limit", "Device limit", FieldKind::Integer)
                    .default_value(0)
                    .description("Concurrent devices; 0 means unlimited."),
                Field::new("burnable", "Burnable", FieldKind::Boolean)
                    .default_value(false)
                    .description("Allow the holder to burn the allowance early."),
                Field::new("inbound_ids", "Inbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of inbound IDs."),
                Field::new("outbound_ids", "Outbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of outbound IDs."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this user template?",
                "The template name, description, and access bundles are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "user_templates.set_access",
            "Set user template access",
            "Replace the inbounds and outbounds allowed by a user template.",
            "user_templates",
            vec!["subscriptions.write".into()],
            vec![
                Field::new("template_id", "Template ID", FieldKind::String).required(),
                Field::new("inbound_ids", "Inbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of inbound IDs."),
                Field::new("outbound_ids", "Outbounds (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of outbound IDs."),
            ],
        )
        .result("Updated user template."),
        ActionSpec::new(
            "user_templates.delete",
            "Delete user template",
            "Remove a user template. Issued packages keep their materialized access.",
            "user_templates",
            vec!["subscriptions.write".into()],
            vec![Field::new("template_id", "Template ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this user template?",
                "New packages will no longer be issued from this template.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}

fn inbounds_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "inbounds.list",
            "List inbounds",
            "List panel-owned data-plane inbounds and their node/user counts.",
            "inbounds",
            vec!["nodes.read".into()],
            vec![],
        )
        .safe()
        .audit_read()
        .result("Inbound summaries."),
        ActionSpec::new(
            "inbounds.get",
            "Inbound details",
            "Read one inbound with its settings, assigned nodes, and credentials.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![Field::new("inbound_id", "Inbound ID", FieldKind::String).required()],
        )
        .safe()
        .audit_read()
        .result("Inbound definition, assigned nodes, and user credentials."),
        ActionSpec::new(
            "inbounds.import",
            "Import inbound",
            "Create or fully replace a protocol inbound and its user credentials.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("inbound_id", "Inbound ID", FieldKind::String)
                    .advanced()
                    .description("Existing inbound to replace; omit to create a new one."),
                Field::new("name", "Name", FieldKind::String).required(),
                Field::new("protocol", "Protocol", FieldKind::Select)
                    .choices([
                        ("wireguard", "WireGuard"),
                        ("amneziawg", "AmneziaWG"),
                        ("openvpn", "OpenVPN"),
                        ("l2tp", "L2TP"),
                        ("l2tp-ipsec", "L2TP/IPsec (Apple)"),
                        ("ikev2", "IKEv2"),
                        ("shadowsocks", "Shadowsocks"),
                        ("hysteria2", "Hysteria 2"),
                        ("trojan", "Trojan / WebSocket"),
                        ("socks", "SOCKS5 proxy"),
                        ("http", "HTTP proxy"),
                        ("mixed", "Mixed SOCKS5/HTTP"),
                    ])
                    .default_value("wireguard"),
                Field::new("settings", "Settings (JSON)", FieldKind::Json).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
                Field::new("users", "Users (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of {subscription_id, credentials, enabled}."),
                Field::new("enabled", "Enabled", FieldKind::Boolean).default_value(true),
            ],
        )
        .confirm(
            Confirm::new(
                "Import this inbound?",
                "The full inbound definition, node assignments, and user credentials are replaced.",
            )
            .confirm_label("Import")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning),
        ActionSpec::new(
            "inbounds.assign",
            "Assign inbound",
            "Replace the nodes that receive an inbound.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("inbound_id", "Inbound ID", FieldKind::String).required(),
                Field::new("node_ids", "Nodes (JSON)", FieldKind::Json)
                    .required()
                    .description("JSON array of node ULIDs."),
            ],
        )
        .result("Updated inbound."),
        ActionSpec::new(
            "inbounds.set_enabled",
            "Enable or disable inbound",
            "Turn an inbound on or off on all assigned nodes.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![
                Field::new("inbound_id", "Inbound ID", FieldKind::String).required(),
                Field::new("enabled", "Enabled", FieldKind::Boolean).required(),
            ],
        )
        .result("Updated inbound."),
        ActionSpec::new(
            "inbounds.delete",
            "Delete inbound",
            "Remove an inbound and its credentials from every assigned node.",
            "inbounds",
            vec!["nodes.write".into()],
            vec![Field::new("inbound_id", "Inbound ID", FieldKind::String).required()],
        )
        .confirm(
            Confirm::new(
                "Delete this inbound?",
                "Assigned nodes remove the inbound at their next sync.",
            )
            .confirm_label("Delete")
            .danger(DangerLevel::Danger),
        )
        .danger(DangerLevel::Danger),
    ]
}

fn routing_specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "routing.graph",
            "Routing graph",
            "Assignment topology with live user and node counters.",
            "routing",
            vec!["system.read".into()],
            vec![],
        )
        .safe()
        .result("Graph nodes, edges, and summary counters."),
    ]
}

#[derive(Debug, Clone, Copy)]
pub struct PermissionScope {
    pub id: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub group: &'static str,
}

pub fn permission_scopes() -> Vec<PermissionScope> {
    vec![
        PermissionScope {
            id: "subscriptions.read",
            label: "Read users and packages",
            description: "Read users, packages, quotas, assignments, and subscription access.",
            group: "Users",
        },
        PermissionScope {
            id: "subscriptions.write",
            label: "Manage users and packages",
            description: "Create users, change balances and quotas, issue packages, and edit user templates.",
            group: "Users",
        },
        PermissionScope {
            id: "vouchers.write",
            label: "Redeem vouchers",
            description: "Redeem voucher tokens and credit or bootstrap subscriptions.",
            group: "Users",
        },
        PermissionScope {
            id: "nodes.read",
            label: "Read infrastructure",
            description: "Read nodes, inbounds, outbounds, assignments, and routing topology.",
            group: "Infrastructure",
        },
        PermissionScope {
            id: "nodes.write",
            label: "Manage infrastructure",
            description: "Manage nodes, inbounds, outbounds, assignments, and routing.",
            group: "Infrastructure",
        },
        PermissionScope {
            id: "system.read",
            label: "Read system",
            description: "Read server status and routing graph data.",
            group: "System",
        },
        PermissionScope {
            id: "system.write",
            label: "Manage system",
            description: "Journal checkpoints and pruning, notification hooks and delivery, alerts, and node drain.",
            group: "System",
        },
        PermissionScope {
            id: "backups.write",
            label: "Run backups",
            description: "Run database backups without granting other system mutations.",
            group: "System",
        },
        PermissionScope {
            id: "audit.read",
            label: "Read audit data",
            description: "Read the journal, archives, checkpoints, alerts, and notification history.",
            group: "Audit",
        },
        PermissionScope {
            id: "auth.write",
            label: "Manage own credentials",
            description: "Create and revoke the signed-in account's API tokens and manage MFA.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.read",
            label: "Read API keys",
            description: "Read API-key metadata for your own account; the owner may read any admin's keys.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.create",
            label: "Create API keys",
            description: "Create API keys for your own account; the owner may create keys for any admin.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.update",
            label: "Update API keys",
            description: "Rename, re-scope, expire, or revoke API keys you are allowed to manage.",
            group: "Account",
        },
        PermissionScope {
            id: "api_keys.delete",
            label: "Delete API keys",
            description: "Permanently delete API keys you are allowed to manage.",
            group: "Account",
        },
        PermissionScope {
            id: "panel.admins.read",
            label: "Read panel admins",
            description: "Read panel admin accounts and their API-token metadata.",
            group: "Panel",
        },
        PermissionScope {
            id: "panel.admins.write",
            label: "Manage panel admins",
            description: "Create, scope, disable, reset, and delete panel admin accounts and their tokens.",
            group: "Panel",
        },
        PermissionScope {
            id: "subscriptions.templates.read",
            label: "Read subscription page",
            description: "Read subscription page templates, settings, and per-user overrides.",
            group: "Subscriptions",
        },
        PermissionScope {
            id: "subscriptions.templates.write",
            label: "Manage subscription page",
            description: "Manage page templates, admin-wide defaults, and per-user overrides.",
            group: "Subscriptions",
        },
    ]
}

pub fn known_permission_scope(id: &str) -> bool {
    permission_scopes().iter().any(|scope| scope.id == id)
}

/// Scopes that can be granted with own-data semantics. These currently cover
/// subscription users and their packages/quotas.
pub fn ownable_permission_scopes() -> Vec<PermissionScope> {
    // Page templates and admin-wide settings are shared state, so they stay
    // all-data even though their IDs share the `subscriptions.` prefix.
    const OWNABLE: &[&str] = &["subscriptions.read", "subscriptions.write"];
    permission_scopes()
        .into_iter()
        .filter(|scope| OWNABLE.contains(&scope.id))
        .collect()
}

pub fn known_ownable_permission_scope(id: &str) -> bool {
    ownable_permission_scopes()
        .iter()
        .any(|scope| scope.id == id)
}

pub fn specs() -> Vec<ActionSpec> {
    let mut specs = Vec::new();
    specs.extend(overview_specs());
    specs.extend(logs_specs_1());
    specs.extend(logs_specs_2());
    specs.extend(subscriptions_specs_1());
    specs.extend(subscriptions_specs_2());
    specs.extend(subscriptions_specs_3());
    specs.extend(batch::specs());
    specs.extend(vouchers_specs());
    specs.extend(nodes_specs());
    specs.extend(outbounds_specs());
    specs.extend(user_templates_specs());
    specs.extend(inbounds_specs());
    specs.extend(routing_specs());
    specs.extend(account::specs());
    specs.extend(panel::specs());
    specs.extend(api_keys::specs());
    specs.extend(subscription_pages::specs());
    for spec in &mut specs {
        spec.previewable = matches!(
            spec.id.as_str(),
            "subscriptions.credit"
                | "subscriptions.debit"
                | "subscriptions.activate_quota"
                | "subscriptions.activate_roaming"
                | "subscriptions.burn_quota"
                | "subscriptions.void_quota"
                | "subscriptions.set_devices"
                | "subscriptions.assign"
                | "subscriptions.unassign"
                | "subscriptions.set_assignments"
                | "nodes.provision"
                | "nodes.revoke"
                | "nodes.sync"
                | "jobs.replay"
        );
    }
    specs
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
            actions: Vec::new(),
        },
        NavItem {
            id: "subscriptions".into(),
            label: "Users".into(),
            icon: "users".into(),
            order: 10,
            actions: Vec::new(),
        },
        NavItem {
            id: "subscription".into(),
            label: "Subscription".into(),
            icon: "book".into(),
            order: 15,
            actions: Vec::new(),
        },
        NavItem {
            id: "vouchers".into(),
            label: "Vouchers".into(),
            icon: "ticket".into(),
            order: 20,
            actions: Vec::new(),
        },
        NavItem {
            id: "user_templates".into(),
            label: "User templates".into(),
            icon: "package".into(),
            order: 25,
            actions: Vec::new(),
        },
        NavItem {
            id: "fleet".into(),
            label: "Fleet".into(),
            icon: "activity".into(),
            order: 28,
            actions: Vec::new(),
        },
        NavItem {
            id: "nodes".into(),
            label: "Nodes".into(),
            icon: "server".into(),
            order: 30,
            actions: Vec::new(),
        },
        NavItem {
            id: "inbounds".into(),
            label: "Inbounds".into(),
            icon: "globe".into(),
            order: 31,
            actions: Vec::new(),
        },
        NavItem {
            id: "outbounds".into(),
            label: "Outbounds".into(),
            icon: "link".into(),
            order: 32,
            actions: Vec::new(),
        },
        NavItem {
            id: "routing".into(),
            label: "Routing".into(),
            icon: "route".into(),
            order: 33,
            actions: Vec::new(),
        },
        NavItem {
            id: "api_keys".into(),
            label: "API keys".into(),
            icon: "key".into(),
            order: 89,
            actions: Vec::new(),
        },
        NavItem {
            id: "panel".into(),
            label: "Admins".into(),
            icon: "settings".into(),
            order: 90,
            actions: Vec::new(),
        },
        NavItem {
            id: "logs".into(),
            label: "Logs".into(),
            icon: "receipt".into(),
            order: 38,
            actions: Vec::new(),
        },
    ];
    for item in &mut navigation {
        item.actions = actions
            .iter()
            .filter(|action| action.category == item.id)
            .map(|action| action.id.clone())
            .collect();
    }
    navigation.retain(|item| !item.actions.is_empty() || item.id == "fleet");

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
    spec: &ActionSpec,
    input: &Map<String, Value>,
    request_id: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let action_id = spec.id.as_str();
    crate::policy::authorize(state, principal, spec, input).await?;
    match action_id {
        "server.status" => server_status(state, now).await,
        "jobs.list" => list_jobs(state, input).await,
        "jobs.get" => get_job(state, input).await,
        "jobs.replay" => replay_job(state, principal, input, now).await,
        "journal.list" => list_journal(state, input).await,
        "journal.export" => export_journal(state, input).await,
        "journal.archive" => archive_journal(state, input).await,
        "journal.verify" => verify_journal(state, input).await,
        "journal.checkpoint" => create_checkpoint(state, now).await,
        "journal.checkpoints" => list_checkpoints(state, input).await,
        "journal.prune" => prune_journal(state, input, now).await,
        "system.backup" => backup_database(state, input, now).await,
        "alerts.list" => list_alerts(state, input).await,
        "alerts.ack" => acknowledge_alert(state, principal, input, now).await,
        "notifications.list" => list_notifications(state, principal, input).await,
        "notifications.read" => read_notification(state, principal, input, now).await,
        "notifications.ack" => acknowledge_notification(state, principal, input, now).await,
        "notifications.read_all" => read_all_notifications(state, principal, now).await,
        "notifications.hooks" => list_notification_hooks(state, input).await,
        "notifications.hook.create" => create_notification_hook(state, input, now).await,
        "notifications.hook.delete" => delete_notification_hook(state, input).await,
        "notifications.send" => send_notification(state, input, now).await,
        "journal.get" => get_journal_entry(state, input).await,
        "subscriptions.list" => list_subscriptions(state, principal, input).await,
        "subscriptions.get" => get_subscription(state, input).await,
        "subscriptions.channels" => list_channels(state, input).await,
        "subscriptions.access" => get_subscription_access(state, input).await,
        "subscriptions.devices" => list_subscription_devices(state, input).await,
        "subscriptions.set_access" => set_subscription_access(state, input, now).await,
        "subscriptions.set_route" => set_subscription_route(state, input, now).await,
        "subscriptions.clear_route" => clear_subscription_route(state, input, now).await,
        "subscriptions.create" => create(state, principal, input, now).await,
        "subscriptions.create_empty" => create_empty(state, principal, input, now).await,
        "subscriptions.activate_quota" => activate(state, input, now, data_quota(input)?).await,
        "subscriptions.activate_roaming" => {
            activate(state, input, now, roaming_quota(input)?).await
        }
        "subscriptions.credit" => credit(state, input, now).await,
        "subscriptions.debit" => debit(state, input, now).await,
        "subscriptions.batch_credit" => batch_credit(state, input, now).await,
        "subscriptions.batch_debit" => batch_debit(state, input, now).await,
        "subscriptions.batch_activate_quota" => {
            batch_activate(state, input, now, data_quota(input)?).await
        }
        "subscriptions.batch_activate_roaming" => {
            batch_activate(state, input, now, roaming_quota(input)?).await
        }
        "subscriptions.batch_set_devices" => batch_set_devices(state, input, now).await,
        "subscriptions.batch_assign" => batch_assign(state, input).await,
        "subscriptions.batch_unassign" => batch_unassign(state, input).await,
        "subscriptions.batch_create" => batch::create(state, principal, input, now).await,
        "subscriptions.batch_delete" => batch::delete(state, input, now).await,
        "subscriptions.batch_add_package" => batch::add_package(state, input, now).await,
        "subscriptions.batch_revoke_package" => batch::revoke_package(state, input, now).await,
        "subscriptions.burn_quota" => burn_quota(state, input, now).await,
        "subscriptions.void_quota" => void_quota(state, input, now).await,
        "subscriptions.set_devices" => set_devices(state, input, now).await,
        "subscriptions.assign" => assign(state, input).await,
        "subscriptions.unassign" => unassign(state, input).await,
        "subscriptions.set_user" => set_subscription_user(state, input).await,
        "subscriptions.add_package" => add_package(state, input, now).await,
        "subscriptions.rotate_package_token" => rotate_package_token(state, input, now).await,
        "subscriptions.revoke_package" => revoke_package(state, input, now).await,
        "subscriptions.set_assignments" => {
            set_assignments(state, principal, input, request_id, now).await
        }
        "vouchers.redeem" => redeem(state, principal, input, now).await,
        "nodes.list" => list_nodes(state).await,
        "nodes.provision" => provision_node(state, input, now).await,
        "nodes.enroll" => enroll_node(state, input, now).await,
        "nodes.sync" => sync_node(state, principal, input, request_id, now).await,
        "nodes.set_address" => set_node_address(state, input).await,
        "nodes.set_location" => set_node_location(state, input).await,
        "nodes.revoke" => revoke_node(state, input).await,
        "nodes.drain" => drain(state, input, now).await,
        "outbounds.list" => list_outbounds(state).await,
        "outbounds.get" => get_outbound(state, input).await,
        "outbounds.import" => import_outbound(state, input, now).await,
        "outbounds.assign" => assign_outbound(state, input, now).await,
        "outbounds.set_enabled" => set_outbound_enabled(state, input, now).await,
        "outbounds.delete" => delete_outbound(state, input).await,
        "user_templates.list" => list_user_templates(state).await,
        "user_templates.get" => get_user_template(state, input).await,
        "user_templates.import" => import_user_template(state, input, now).await,
        "user_templates.set_access" => set_user_template_access(state, input, now).await,
        "user_templates.delete" => delete_user_template(state, input).await,
        "inbounds.list" => list_inbounds(state).await,
        "inbounds.get" => get_inbound(state, input).await,
        "inbounds.import" => import_inbound(state, input, now).await,
        "inbounds.assign" => assign_inbound(state, input, now).await,
        "inbounds.set_enabled" => set_inbound_enabled(state, input, now).await,
        "inbounds.delete" => delete_inbound(state, input).await,
        "routing.graph" => routing_graph(state, now).await,
        "api_keys.list" => api_keys::list(state, principal, input).await,
        "api_keys.create" => api_keys::create(state, principal, input, now).await,
        "api_keys.update" => api_keys::update(state, principal, input, now).await,
        "api_keys.delete" => api_keys::delete(state, principal, input).await,
        "account.mfa.enroll" => mfa::enroll(state, principal, input, now).await,
        "account.mfa.enable" => mfa::enable(state, principal, input, now).await,
        "account.mfa.disable" => mfa::disable(state, principal, input, now).await,
        "account.password.change" => change_password(state, principal, input, now).await,
        "account.settings.get" => account_settings(state, principal).await,
        "panel.admins.list" => panel::list_admins(state, principal).await,
        "panel.admins.create" => panel::create_admin(state, principal, input, now).await,
        "panel.admins.update" => panel::update_admin(state, principal, input).await,
        "panel.admins.password.reset" => panel::reset_password(state, principal, input, now).await,
        "panel.admins.delete" => panel::delete_admin(state, principal, input).await,
        "subscription.settings.get" => subscription_pages::settings_get(state).await,
        "subscription.settings.update" => {
            subscription_pages::settings_update(state, input, now).await
        }
        "subscription.templates.create" => {
            subscription_pages::create_template(state, input, now).await
        }
        "subscription.templates.update" => {
            subscription_pages::update_template(state, input, now).await
        }
        "subscription.templates.delete" => subscription_pages::delete_template(state, input).await,
        "subscription.overrides.get" => subscription_pages::get_override(state, input).await,
        "subscription.overrides.update" => {
            subscription_pages::update_override(state, input, now).await
        }
        "subscription.overrides.delete" => subscription_pages::delete_override(state, input).await,
        "subscription.templates.preview" => {
            subscription_pages::preview_template(state, input).await
        }
        _ => Err(ActionError::not_found(format!(
            "unknown action `{action_id}`"
        ))),
    }
}

pub async fn preview(
    state: &ApiState,
    action_id: &str,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    match action_id {
        "subscriptions.credit" => preview_balance(state, input, true).await,
        "subscriptions.debit" => preview_balance(state, input, false).await,
        "subscriptions.activate_quota" => preview_activate(state, input, now, false).await,
        "subscriptions.activate_roaming" => preview_activate(state, input, now, true).await,
        "subscriptions.burn_quota" => preview_burn(state, input, false).await,
        "subscriptions.void_quota" => preview_burn(state, input, true).await,
        "subscriptions.set_devices" => preview_set_devices(state, input, now).await,
        "subscriptions.assign" => preview_assign(state, input, true).await,
        "subscriptions.unassign" => preview_assign(state, input, false).await,
        "subscriptions.set_assignments" => preview_set_assignments(state, input).await,
        "nodes.provision" => preview_node_provision(state, input).await,
        "nodes.revoke" => preview_node_revoke(state, input).await,
        "nodes.sync" => preview_node_sync(state, input).await,
        "jobs.replay" => preview_job_replay(state, input).await,
        _ => Err(ActionError::bad_request(format!(
            "action `{action_id}` does not support preview"
        ))),
    }
}

async fn preview_balance(
    state: &ApiState,
    input: &Map<String, Value>,
    credit: bool,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let centi = get_u64(input, "centi")?;
    let persisted = load_preview_subscription(state, id).await?;
    let before = persisted.subscription.balance_centi();
    let mut warnings = Vec::new();
    let after = if credit {
        match before.checked_add(centi) {
            Some(value) => value,
            None => {
                warnings.push("Balance overflow; the action will be rejected.".into());
                before
            }
        }
    } else {
        match before.checked_sub(centi) {
            Some(value) => value,
            None => {
                warnings.push("Balance is too low; the action will be rejected.".into());
                before
            }
        }
    };
    let action_id = if credit {
        "subscriptions.credit"
    } else {
        "subscriptions.debit"
    };
    let verb = if credit { "increase" } else { "decrease" };
    Ok(preview_json(
        action_id,
        &format!(
            "Balance will {verb} by {}; new balance {}.",
            money(centi),
            money(after)
        ),
        &format!("User #{id} balance: {} → {}.", money(before), money(after)),
        json!([{"field": "balance_centi", "before": before, "after": after}]),
        warnings,
        json!({
            "subscription_id": id,
            "amount_centi": centi,
            "note": input.get("note").cloned().unwrap_or(Value::Null),
        }),
    ))
}

async fn preview_activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
    roaming: bool,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let quota = if roaming {
        roaming_quota(input)?
    } else {
        data_quota(input)?
    };
    quota.validate().map_err(billing_action_error)?;
    let persisted = load_preview_subscription(state, id).await?;
    let snapshot = persisted.subscription.snapshot();
    let next_id = snapshot.next_quota_id;
    let expires_at = now.saturating_add(u64::from(quota.duration_h) * 3600);
    let kind = if roaming {
        "roaming quota"
    } else {
        "data quota"
    };
    let action_id = if roaming {
        "subscriptions.activate_roaming"
    } else {
        "subscriptions.activate_quota"
    };
    Ok(preview_json(
        action_id,
        &format!("A new {kind} will be activated as quota #{next_id}."),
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
            "package_id": input.get("package_id").cloned().unwrap_or(Value::Null),
            "terms": quota,
            "expires_at": expires_at,
        }),
    ))
}

async fn preview_burn(
    state: &ApiState,
    input: &Map<String, Value>,
    void: bool,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let quota_id = get_u64(input, "quota_id")?;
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
    let id = get_u64(input, "subscription_id")?;
    let devices = u32::try_from(get_u64(input, "devices")?)
        .map_err(|_| ActionError::bad_request("devices is too large"))?;
    let persisted = load_preview_subscription(state, id).await?;
    let before = persisted.subscription.active_devices();
    let balance = persisted.subscription.balance_centi();
    let eligible = |value: u32| {
        persisted
            .subscription
            .quotas()
            .iter()
            .filter(|quota| quota.is_eligible(now, balance, value))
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
    let node_id = get_id(input, "node_id")?;
    let subscription_id = get_u64(input, "subscription_id")?;
    let _ = load_preview_subscription(state, subscription_id).await?;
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
    let current = state
        .store
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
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
    let subscription_id = get_u64(input, "subscription_id")?;
    let desired = get_node_ids(input)?;
    let _ = load_preview_subscription(state, subscription_id).await?;
    for node_id in &desired {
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
    let current = state
        .store
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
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
    let node_id = get_id(input, "node_id")?;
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
    let node_id = get_id(input, "node_id")?;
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
    let assignments = state
        .store
        .assignments_for(node_id)
        .await
        .map_err(store_error)?;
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
    let job_id = get_u64(input, "job_id")?;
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

fn money(centi: u64) -> String {
    format!("{:.2}", centi as f64 / 100.0)
}

fn human_bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if value == 0 {
        return "0 B".to_owned();
    }
    let mut size = value as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if size >= 100.0 {
        format!("{size:.0} {}", UNITS[unit])
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn human_age(now: u64, timestamp: u64) -> String {
    let seconds = now.saturating_sub(timestamp);
    if seconds < 60 {
        format!("{seconds}s ago")
    } else if seconds < 3600 {
        format!("{}m ago", seconds / 60)
    } else if seconds < 86_400 {
        format!("{}h ago", seconds / 3600)
    } else {
        format!("{}d ago", seconds / 86_400)
    }
}

fn short_machine_id(value: &str) -> String {
    if value.len() > 12 {
        format!("{}…{}", &value[..8], &value[value.len() - 3..])
    } else {
        value.to_owned()
    }
}

async fn routing_graph(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let subscriptions = state
        .store
        .list_subscriptions(200)
        .await
        .map_err(store_error)?;
    let nodes = state.store.list_nodes().await.map_err(store_error)?;
    let mut graph_nodes = Vec::new();
    let mut graph_edges = Vec::new();
    let mut assignment_count = 0usize;
    let mut unassigned = 0usize;
    let mut node_counts: std::collections::BTreeMap<sheed_id::Id, usize> =
        std::collections::BTreeMap::new();

    for subscription in &subscriptions {
        let assigned = state
            .store
            .nodes_for(subscription.id)
            .await
            .map_err(store_error)?;
        if assigned.is_empty() {
            unassigned += 1;
        }
        let status = if assigned.is_empty() {
            "warning"
        } else if subscription.active_quota_id.is_some() && subscription.remaining_bytes > 0 {
            "success"
        } else {
            "warning"
        };
        graph_nodes.push(json!({
            "id": format!("subscription-{}", subscription.id),
            "title": format!("User #{}", subscription.id),
            "subtitle": if assigned.is_empty() {
                "Unassigned".to_owned()
            } else {
                format!("{} node(s)", assigned.len())
            },
            "status": status,
            "icon": "users",
            "column": 0,
            "metrics": [
                {"label": "Balance", "value": money(subscription.balance_centi)},
                {"label": "Remaining", "value": human_bytes(subscription.remaining_bytes)},
                {"label": "Packages", "value": subscription.packages.to_string()},
                {"label": "Quotas", "value": subscription.quotas.to_string()},
            ],
            "details": {
                "subscription_id": subscription.id,
                "control_version": subscription.control_version,
                "balance_centi": subscription.balance_centi,
                "remaining_bytes": subscription.remaining_bytes,
                "packages": subscription.packages,
                "quotas": subscription.quotas,
                "active_quota_id": subscription.active_quota_id,
                "last_event_at": subscription.last_event_at,
            },
        }));
        for node_id in &assigned {
            assignment_count += 1;
            *node_counts.entry(*node_id).or_default() += 1;
            graph_edges.push(json!({
                "id": format!("assignment-{}-{}", subscription.id, node_id),
                "from": format!("subscription-{}", subscription.id),
                "to": format!("node-{}", node_id),
                "label": "metering",
                "status": "success",
            }));
        }
    }

    for node in &nodes {
        let count = node_counts.get(&node.id).copied().unwrap_or(0);
        let status = if node.revoked {
            "failed"
        } else if node.last_seen_at.is_some() {
            "success"
        } else {
            "warning"
        };
        graph_nodes.push(json!({
            "id": format!("node-{}", node.id),
            "title": format!("Node {}", short_machine_id(&node.id.to_string())),
            "subtitle": if node.revoked { "Revoked".to_owned() } else { "Active".to_owned() },
            "status": status,
            "icon": "server",
            "column": 1,
            "metrics": [
                {"label": "Assigned", "value": count.to_string()},
                {
                    "label": "Last seen",
                    "value": node
                        .last_seen_at
                        .map(|ts| human_age(now, ts))
                        .unwrap_or_else(|| "Never".to_owned()),
                },
            ],
            "details": {
                "node_id": node.id.to_string(),
                "revoked": node.revoked,
                "last_seen_at": node.last_seen_at,
                "created_at": node.created_at,
                "cert_fingerprint": node.cert_fingerprint,
            },
        }));
    }

    Ok(json!({
        "nodes": graph_nodes,
        "edges": graph_edges,
        "summary": {
            "subscriptions": subscriptions.len(),
            "nodes": nodes.len(),
            "assignments": assignment_count,
            "unassigned": unassigned,
        },
    }))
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
            "balance_centi": item.balance_centi,
            "active_quota_id": item.active_quota_id,
            "remaining_bytes": item.remaining_bytes,
            "overage_bytes": item.overage_bytes,
            "net_remaining_bytes": item.net_remaining_bytes,
            "packages": item.packages,
            "quotas": item.quotas,
            "last_event_at": item.last_event_at,
            "last_usage_at": item.last_usage_at,
        })).collect::<Vec<_>>(),
        "next_cursor": page.next_cursor.map(|cursor| cursor.to_string()),
        "total": page.total,
        "query": query,
    }))
}

async fn list_channels(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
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
    let mut entries = Vec::with_capacity(channels.len());
    let mut canonical: Option<(u64, String, String)> = None;
    for channel in channels {
        let access = state
            .store
            .subscription_access(channel.id)
            .await
            .map_err(store_error)?;
        for package in access.packages.iter().filter(|package| !package.revoked) {
            let candidate = (
                package.created_at,
                package.package_id.clone(),
                package.token.clone(),
            );
            if canonical.as_ref().is_none_or(|current| {
                candidate.0 < current.0 || (candidate.0 == current.0 && candidate.1 < current.1)
            }) {
                canonical = Some(candidate);
            }
        }
        entries.push(json!({
            "subscription_id": channel.id,
            "name": channel.name,
            "packages": channel.packages,
            "quotas": channel.quotas,
            "active_quota_id": channel.active_quota_id,
            "remaining_bytes": channel.remaining_bytes,
            "overage_bytes": channel.overage_bytes,
            "net_remaining_bytes": channel.net_remaining_bytes,
            "package_list": access.packages.iter().map(|package| json!({
                "package_id": package.package_id,
                "template_id": package.template_id,
                "name": package.name,
                "created_at": package.created_at,
                "revoked": package.revoked,
                "inbound_ids": package.inbound_ids,
                "outbound_ids": package.outbound_ids,
                "quota_ids": package.quota_ids,
            })).collect::<Vec<_>>(),
        }));
    }
    let canonical_url = canonical
        .map(|(_, package_id, token)| {
            format!(
                "{}/sub/{package_id}/{token}",
                state.public_url.trim_end_matches('/')
            )
        })
        .unwrap_or_default();
    Ok(json!({
        "user_id": user_id,
        "subscription_id": id,
        "canonical_url": canonical_url,
        "channels": entries,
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
    let quota_packages = state.store.quota_packages(id).await.map_err(store_error)?;
    let (snapshot, overage_bytes) =
        overage::snapshot(state, id, persisted.subscription.snapshot()).await?;
    let mut summary = subscription_json(&persisted.subscription, persisted.control_version);
    summary["overage_bytes"] = json!(overage_bytes);
    summary["net_remaining_bytes"] = json!(
        i128::from(summary["remaining_bytes"].as_u64().unwrap_or(0)) - i128::from(overage_bytes)
    );
    summary["packages"] = json!(
        access
            .packages
            .iter()
            .filter(|package| !package.revoked)
            .count()
    );
    Ok(json!({
        "subscription_id": id,
        "user_id": user_id,
        "name": name,
        "control_version": persisted.control_version,
        "snapshot": snapshot,
        "summary": summary,
        "packages": access.packages.iter().map(|package| package_json(state, package)).collect::<Vec<_>>(),
        "quota_packages": quota_packages,
        "assignments": assignments.iter().map(|node| node.to_string()).collect::<Vec<_>>(),
    }))
}

async fn create(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = get_optional_string(input, "name")?;
    let template_id = get_optional_string(input, "template_id")?;
    if let Some(template_id) = &template_id {
        let template = state
            .store
            .list_user_templates()
            .await
            .map_err(store_error)?
            .into_iter()
            .find(|template| &template.template_id == template_id)
            .ok_or_else(|| ActionError::not_found("user template not found"))?;
        if !template.enabled {
            return Err(ActionError::bad_request("user template is disabled"));
        }
    }
    let balance = match input.get("balance_centi") {
        None | Some(Value::Null) => 0,
        Some(_) => get_u64(input, "balance_centi")?,
    };
    let starter_gb = match input.get("gb") {
        None | Some(Value::Null) => None,
        Some(_) => Some(get_u64(input, "gb")?),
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
    let mut subscription = Subscription::with_balance(id, balance);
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
    let mut package = None;
    let mut package_id = None;
    let mut quota_id = quota_id;
    if let Some(template_id) = &template_id {
        let mut package_input = Map::new();
        package_input.insert("subscription_id".into(), json!(id));
        package_input.insert("template_id".into(), json!(template_id));
        let added = add_package(state, &package_input, now).await?;
        package_id = added
            .get("package")
            .and_then(|package| package.get("package_id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        quota_id = added
            .get("package")
            .and_then(|package| package.get("quota_ids"))
            .and_then(Value::as_array)
            .and_then(|ids| ids.first())
            .and_then(Value::as_u64)
            .or(quota_id);
        package = Some(added);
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
            "balance_centi": balance,
            "template_id": template_id,
            "package_id": package_id,
            "quota_id": quota_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "name": name,
        "balance_centi": balance,
        "template_id": template_id,
        "package_id": package_id,
        "quota_id": quota_id,
        "package": package,
        "created": true,
    }))
}

async fn create_empty(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let user_id = input.get("user_id").and_then(Value::as_u64).unwrap_or(id);
    let name = get_optional_string(input, "name")?;
    let subscription = Subscription::new(id);
    state
        .store
        .insert_subscription_named_for_user(&subscription, name.as_deref(), user_id, 1, now)
        .await
        .map_err(|error| match error {
            StoreError::Conflict(_) => ActionError::conflict(format!("user {id} already exists")),
            other => store_error(other),
        })?;
    state
        .store
        .set_subscription_manager(id, principal.user_id)
        .await
        .map_err(store_error)?;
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

async fn set_subscription_user(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let user_id = get_u64(input, "user_id")?;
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

async fn activate(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
    quota: Quota,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let package_id = get_optional_string(input, "package_id")?;
    if let Some(package_id) = &package_id {
        let package = state
            .store
            .package(package_id)
            .await
            .map_err(store_error)?
            .filter(|package| package.subscription_id == id && !package.revoked)
            .ok_or_else(|| ActionError::not_found("package not found"))?;
        let _ = package;
    }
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
    if let (Some(package_id), Some(quota_id)) = (&package_id, quota_id) {
        state
            .store
            .set_quota_package(id, quota_id, package_id)
            .await
            .map_err(store_error)?;
    }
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
            "package_id": package_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "subscription_id": id,
        "quota_id": quota_id,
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
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    notify_subscription(
        state,
        id,
        "subscription.credited",
        "info",
        format!("User #{id} credited"),
        Some(format!("+{centi} centi")),
        json!({ "subscription_id": id, "centi": centi, "balance_centi": persisted.subscription.balance_centi() }),
        now,
    )
    .await;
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
        .ok_or_else(|| ActionError::not_found(format!("user {id} does not exist")))?;
    notify_subscription(
        state,
        id,
        "subscription.debited",
        "info",
        format!("User #{id} debited"),
        Some(format!("-{centi} centi")),
        json!({ "subscription_id": id, "centi": centi, "balance_centi": persisted.subscription.balance_centi() }),
        now,
    )
    .await;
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
    for item in &changed {
        notify_subscription(
            state,
            item.id,
            "subscription.credited",
            "info",
            format!("User #{} credited", item.id),
            Some(format!("+{centi} centi")),
            json!({ "subscription_id": item.id, "centi": centi }),
            now,
        )
        .await;
    }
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
    for item in &changed {
        notify_subscription(
            state,
            item.id,
            "subscription.debited",
            "info",
            format!("User #{} debited", item.id),
            Some(format!("-{centi} centi")),
            json!({ "subscription_id": item.id, "centi": centi }),
            now,
        )
        .await;
    }
    Ok(batch_json(&changed))
}

async fn batch_activate(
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

#[allow(clippy::too_many_arguments)]
async fn notify_subscription(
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
        crate::notifications::create_subscription(&state.store, &state.events, notification).await;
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
        return Err(ActionError::bad_request("select at least one user"));
    }
    if array.len() > 1000 {
        return Err(ActionError::bad_request("at most 1000 users per batch"));
    }
    let mut ids = array
        .iter()
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| ActionError::bad_request("user ids must be integers"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

async fn burn_quota(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let quota_id = get_u64(input, "quota_id")?;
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

async fn void_quota(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let quota_id = get_u64(input, "quota_id")?;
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

async fn set_devices(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    let devices = u32::try_from(get_u64(input, "devices")?)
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

async fn list_journal(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let filter = journal_filter(input, 100);
    let (entries, next_cursor) = state
        .store
        .query_journal(&filter, false)
        .await
        .map_err(store_error)?;
    let (counts, errors) = state.store.journal_counts().await.map_err(store_error)?;
    Ok(json!({
        "entries": entries.iter().map(journal_entry_json).collect::<Vec<_>>(),
        "counts": {
            "job": counts.get("job").copied().unwrap_or(0),
            "action": counts.get("action").copied().unwrap_or(0),
            "schedule": counts.get("schedule").copied().unwrap_or(0),
            "backup": counts.get("backup").copied().unwrap_or(0),
            "system": counts.get("system").copied().unwrap_or(0),
            "security": counts.get("security").copied().unwrap_or(0),
            "node": counts.get("node").copied().unwrap_or(0),
            "alert": counts.get("alert").copied().unwrap_or(0),
            "errors": errors,
        },
        "next_cursor": next_cursor,
    }))
}

fn filter_str<'a>(input: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    input
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && *value != "all")
}

fn csv_list(input: &Map<String, Value>, name: &str) -> Vec<String> {
    input
        .get(name)
        .and_then(Value::as_str)
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty() && *value != "all")
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn journal_filter(input: &Map<String, Value>, default_limit: usize) -> JournalFilter {
    let mut sources = csv_list(input, "sources");
    if sources.is_empty()
        && let Some(source) = filter_str(input, "source")
    {
        sources.push(source.to_owned());
    }
    let mut levels = csv_list(input, "levels");
    if levels.is_empty()
        && let Some(level) = filter_str(input, "level")
    {
        levels.push(level.to_owned());
    }
    JournalFilter {
        sources,
        levels,
        query: filter_str(input, "query").map(str::to_owned),
        full_text: input
            .get("full_text")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        actor: filter_str(input, "actor").map(str::to_owned),
        actor_ip: filter_str(input, "actor_ip").map(str::to_owned),
        source_id: filter_str(input, "source_id").map(str::to_owned),
        request_id: filter_str(input, "request_id").map(str::to_owned),
        context: input
            .get("context")
            .filter(|value| value.is_object())
            .cloned(),
        since: input.get("since").and_then(Value::as_u64),
        until: input.get("until").and_then(Value::as_u64),
        sort_asc: input.get("sort").and_then(Value::as_str) == Some("asc"),
        limit: input
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(default_limit as u64) as usize,
        cursor: input.get("cursor").and_then(Value::as_u64),
    }
}

async fn export_journal(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let format = input
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("jsonl");
    if !matches!(format, "jsonl" | "csv") {
        return Err(ActionError::bad_request(
            "`format` must be `jsonl` or `csv`",
        ));
    }
    let scope = input.get("scope").and_then(Value::as_str).unwrap_or("hot");
    let filter = journal_filter(input, 1000);
    let selected = input
        .get("ids")
        .and_then(Value::as_array)
        .map(|values| values.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
        .unwrap_or_default();
    let mut entries = if !selected.is_empty() {
        state
            .store
            .journal_by_ids(&selected, filter.limit.max(selected.len()))
            .await
            .map_err(store_error)?
    } else {
        match scope {
            "hot" => state
                .store
                .export_journal_filtered(&filter, false)
                .await
                .map_err(store_error)?,
            "archive" => state
                .store
                .export_journal_filtered(&filter, true)
                .await
                .map_err(store_error)?,
            "all" => {
                let mut entries = state
                    .store
                    .export_journal_filtered(&filter, false)
                    .await
                    .map_err(store_error)?;
                entries.extend(
                    state
                        .store
                        .export_journal_filtered(&filter, true)
                        .await
                        .map_err(store_error)?,
                );
                entries.sort_by_key(|entry| std::cmp::Reverse(entry.id));
                entries.truncate(filter.limit);
                entries
            }
            _ => {
                return Err(ActionError::bad_request(
                    "`scope` must be `hot`, `archive`, or `all`",
                ));
            }
        }
    };
    if selected.is_empty() {
        entries.sort_by_key(|entry| {
            if filter.sort_asc {
                entry.id
            } else {
                u64::MAX - entry.id
            }
        });
    }
    let content = if format == "csv" {
        let mut out = String::from(
            "id,created_at,source,source_id,level,actor,request_id,status,error_code,duration_ms,message\n",
        );
        for entry in &entries {
            out.push_str(&csv_row(entry));
            out.push('\n');
        }
        out
    } else {
        let mut out = String::new();
        for entry in &entries {
            out.push_str(&journal_entry_json(entry).to_string());
            out.push('\n');
        }
        out
    };
    Ok(json!({
        "format": format,
        "scope": if selected.is_empty() { scope } else { "selected" },
        "count": entries.len(),
        "content": content,
    }))
}

fn csv_row(entry: &JournalEntry) -> String {
    let fields = [
        entry.id.to_string(),
        entry.created_at.to_string(),
        entry.source.clone(),
        entry.source_id.clone().unwrap_or_default(),
        entry.level.clone(),
        entry.actor.clone().unwrap_or_default(),
        entry.request_id.clone().unwrap_or_default(),
        entry.status.clone().unwrap_or_default(),
        entry.error_code.clone().unwrap_or_default(),
        entry
            .duration_ms
            .map(|value| value.to_string())
            .unwrap_or_default(),
        entry.message.clone(),
    ];
    fields
        .iter()
        .map(|value| {
            if value.contains([',', '"', '\n']) {
                format!("\"{}\"", value.replace('"', "\"\""))
            } else {
                value.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

async fn archive_journal(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let filter = journal_filter(input, 100);
    let (entries, next_cursor) = state
        .store
        .query_journal(&filter, true)
        .await
        .map_err(store_error)?;
    let (counts, errors) = state
        .store
        .journal_archive_counts()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "entries": entries.iter().map(journal_entry_json).collect::<Vec<_>>(),
        "counts": {
            "job": counts.get("job").copied().unwrap_or(0),
            "action": counts.get("action").copied().unwrap_or(0),
            "schedule": counts.get("schedule").copied().unwrap_or(0),
            "backup": counts.get("backup").copied().unwrap_or(0),
            "system": counts.get("system").copied().unwrap_or(0),
            "security": counts.get("security").copied().unwrap_or(0),
            "node": counts.get("node").copied().unwrap_or(0),
            "alert": counts.get("alert").copied().unwrap_or(0),
            "errors": errors,
        },
        "next_cursor": next_cursor,
    }))
}

async fn verify_journal(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let include_archive = input
        .get("include_archive")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(1000) as usize;
    let cursor = input.get("cursor").and_then(Value::as_u64);
    let after_hash = filter_str(input, "after_hash");
    let batch = state
        .store
        .verify_journal_batch(include_archive, cursor, after_hash, limit)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "checked": batch.checked,
        "valid": batch.first_broken_id.is_none(),
        "complete": batch.next_cursor.is_none(),
        "first_broken_id": batch.first_broken_id,
        "next_cursor": batch.next_cursor,
        "last_hash": batch.last_hash,
    }))
}

async fn create_checkpoint(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let checkpoint = crate::checkpoints::create(&state.store, now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "checkpoint_id": checkpoint.id,
        "last_id": checkpoint.last_id,
        "last_hash": checkpoint.last_hash,
        "signature": checkpoint.signature,
        "created_at": checkpoint.created_at,
    }))
}

async fn list_checkpoints(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
    let checkpoints = state
        .store
        .list_journal_checkpoints(limit)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "checkpoints": checkpoints.iter().map(|checkpoint| json!({
            "checkpoint_id": checkpoint.id,
            "last_id": checkpoint.last_id,
            "last_hash": checkpoint.last_hash,
            "signature": checkpoint.signature,
            "created_at": checkpoint.created_at,
        })).collect::<Vec<_>>(),
    }))
}

async fn prune_journal(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let days = input
        .get("retention_days")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    if days == 0 {
        return Err(ActionError::bad_request("retention_days must be positive"));
    }
    let max_rows = input.get("max_rows").and_then(Value::as_u64).unwrap_or(0);
    let deleted = state
        .store
        .prune_journal_with_limit(days, max_rows, now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "retention_days": days,
        "max_rows": max_rows,
        "archived": deleted,
    }))
}

async fn backup_database(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let label = input
        .get("label")
        .and_then(Value::as_str)
        .map(|value| value.trim().chars().take(64).collect::<String>())
        .filter(|value| !value.is_empty());
    let directory = crate::backup::backup_directory();
    let report = crate::backup::run(&state.store, &directory, label, now)
        .await
        .map_err(|error| ActionError::internal(format!("backup failed: {error:#}")))?;
    Ok(json!({
        "path": report.path.display().to_string(),
        "manifest_path": report.manifest_path.display().to_string(),
        "size_bytes": report.size_bytes,
        "sha256": report.sha256,
        "label": report.label,
    }))
}

async fn list_alerts(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let (entries, next_cursor) = state
        .store
        .list_journal(
            Some("alert"),
            None,
            None,
            None,
            None,
            None,
            None,
            limit,
            None,
        )
        .await
        .map_err(store_error)?;
    let states = state.store.list_alert_states().await.map_err(store_error)?;
    Ok(json!({
        "alerts": entries.iter().map(journal_entry_json).collect::<Vec<_>>(),
        "states": states.iter().map(|state| json!({
            "rule": state.rule,
            "last_fired_at": state.last_fired_at,
            "status": state.status,
            "acknowledged_at": state.acknowledged_at,
            "acknowledged_by": state.acknowledged_by,
        })).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    }))
}

async fn acknowledge_alert(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let rule = get_str(input, "rule")?;
    let found = state
        .store
        .acknowledge_alert(rule, &principal.username, now)
        .await
        .map_err(store_error)?;
    if !found {
        return Err(ActionError::not_found(format!(
            "alert rule `{rule}` has not fired"
        )));
    }
    let mut entry = JournalAppend::new("alert", "info", "Alert acknowledged", now);
    entry.source_id = Some(rule.to_owned());
    entry.actor = Some(principal.username.clone());
    entry.status = Some("acknowledged".into());
    let _ = state.store.append_journal(entry).await;
    Ok(json!({ "rule": rule, "acknowledged": true }))
}

async fn list_notifications(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let filter = NotificationFilter {
        scope: filter_str(input, "scope").map(str::to_owned),
        kind: filter_str(input, "kind").map(str::to_owned),
        severity: filter_str(input, "severity").map(str::to_owned),
        unread: input
            .get("unread")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        limit: input.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize,
        cursor: input
            .get("cursor")
            .and_then(Value::as_str)
            .and_then(|value| {
                let (flag, id) = value.split_once(':')?;
                let unread = match flag {
                    "1" => true,
                    "0" => false,
                    _ => return None,
                };
                Some(NotificationCursor {
                    unread,
                    id: id.parse().ok()?,
                })
            }),
    };
    let (notifications, next_cursor, unread) = state
        .store
        .list_notifications(principal.user_id, &filter)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "notifications": notifications.iter().map(notification_json).collect::<Vec<_>>(),
        "unread": unread,
        "next_cursor": next_cursor.map(|cursor| {
            format!("{}:{}", if cursor.unread { 1 } else { 0 }, cursor.id)
        }),
    }))
}

async fn read_notification(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "notification_id")?;
    let found = state
        .store
        .mark_notification_read(id, principal.user_id, now)
        .await
        .map_err(store_error)?;
    if !found {
        return Err(ActionError::not_found(format!(
            "notification {id} is not visible to this user"
        )));
    }
    Ok(json!({ "notification_id": id, "read": true }))
}

async fn acknowledge_notification(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "notification_id")?;
    let found = state
        .store
        .acknowledge_notification(id, principal.user_id, now)
        .await
        .map_err(store_error)?;
    if !found {
        return Err(ActionError::not_found(format!(
            "notification {id} is not visible to this user"
        )));
    }
    // Acknowledging an alert notification also silences the shared alert rule
    // so reminders stop until the underlying condition clears.
    if let Some(kind) = state
        .store
        .notification_kind(id)
        .await
        .map_err(store_error)?
        && let Some(rule) = kind.strip_prefix("alert.")
    {
        let _ = state
            .store
            .acknowledge_alert(rule, &principal.username, now)
            .await;
    }
    Ok(json!({ "notification_id": id, "acknowledged": true }))
}

async fn read_all_notifications(
    state: &ApiState,
    principal: &Principal,
    now: u64,
) -> Result<Value, ActionError> {
    let changed = state
        .store
        .mark_all_notifications_read(principal.user_id, now)
        .await
        .map_err(store_error)?;
    Ok(json!({ "read": changed }))
}

async fn list_notification_hooks(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let mut hooks = state
        .store
        .list_notification_hooks()
        .await
        .map_err(store_error)?;
    hooks.truncate(limit);
    Ok(json!({
        "hooks": hooks.iter().map(|hook| json!({
            "hook_id": hook.id,
            "scope": hook.scope,
            "kind": hook.kind,
            "url": hook.url,
            "has_secret": hook.secret.as_deref().is_some_and(|value| !value.is_empty()),
            "enabled": hook.enabled,
            "created_at": hook.created_at,
        })).collect::<Vec<_>>(),
    }))
}

async fn create_notification_hook(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let scope = get_str(input, "scope")?;
    if !matches!(scope, "panel" | "subscription" | "all") {
        return Err(ActionError::bad_request(
            "`scope` must be `panel`, `subscription`, or `all`",
        ));
    }
    let url = get_str(input, "url")?;
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ActionError::bad_request("`url` must be http(s)"));
    }
    let kind = filter_str(input, "kind");
    let secret = filter_str(input, "secret");
    let hook = state
        .store
        .create_notification_hook(scope, kind, url, secret, now)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "hook_id": hook.id,
        "scope": hook.scope,
        "kind": hook.kind,
        "url": hook.url,
        "enabled": hook.enabled,
        "created_at": hook.created_at,
    }))
}

async fn delete_notification_hook(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "hook_id")?;
    let found = state
        .store
        .delete_notification_hook(id)
        .await
        .map_err(store_error)?;
    if !found {
        return Err(ActionError::not_found(format!("hook {id} does not exist")));
    }
    Ok(json!({ "hook_id": id, "deleted": true }))
}

async fn send_notification(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let scope = get_str(input, "scope")?;
    if !matches!(scope, "panel" | "subscription") {
        return Err(ActionError::bad_request(
            "`scope` must be `panel` or `subscription`",
        ));
    }
    let subscription_id = if scope == "subscription" {
        Some(get_u64(input, "subscription_id")?)
    } else {
        None
    };
    let notification = NotificationInput {
        scope: scope.to_owned(),
        kind: filter_str(input, "kind").unwrap_or("custom").to_owned(),
        severity: filter_str(input, "severity").unwrap_or("info").to_owned(),
        title: get_str(input, "title")?.to_owned(),
        body: filter_str(input, "body").map(str::to_owned),
        context: input
            .get("context")
            .filter(|value| value.is_object())
            .cloned(),
        source: Some("manual".into()),
        source_id: None,
        subscription_id,
        created_at: now,
    };
    let created = if scope == "panel" {
        crate::notifications::create_panel(&state.store, &state.events, notification).await
    } else {
        crate::notifications::create_subscription(&state.store, &state.events, notification).await
    }
    .map_err(store_error)?;
    Ok(json!({
        "notification_id": created.id,
        "scope": created.scope,
        "kind": created.kind,
        "created_at": created.created_at,
    }))
}

async fn get_journal_entry(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "id")?;
    let entry = state
        .store
        .journal_entry(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("journal entry {id} does not exist")))?;
    Ok(json!({ "entry": journal_entry_json(&entry) }))
}

fn notification_json(notification: &sheed_store::Notification) -> Value {
    json!({
        "notification_id": notification.id,
        "scope": notification.scope,
        "kind": notification.kind,
        "severity": notification.severity,
        "title": notification.title,
        "body": notification.body,
        "context": notification.context.as_ref().map(redacted_value),
        "source": notification.source,
        "source_id": notification.source_id,
        "subscription_id": notification.subscription_id,
        "created_at": notification.created_at,
        "read_at": notification.read_at,
        "acknowledged_at": notification.acknowledged_at,
    })
}

fn journal_entry_json(entry: &JournalEntry) -> Value {
    json!({
        "log_id": entry.id,
        "source": entry.source,
        "source_id": entry.source_id,
        "level": entry.level,
        "message": entry.message,
        "context": entry.context.as_ref().map(redacted_value),
        "actor": entry.actor,
        "request_id": entry.request_id,
        "actor_ip": entry.actor_ip,
        "user_agent": entry.user_agent,
        "auth_method": entry.auth_method,
        "client_type": entry.client_type,
        "client_version": entry.client_version,
        "status": entry.status,
        "duration_ms": entry.duration_ms,
        "error_code": entry.error_code,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "hash_version": entry.hash_version,
        "created_at": entry.created_at,
    })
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
    let trace = if let Some(request_id) = job.request_id.as_deref() {
        let (entries, _) = state
            .store
            .list_journal(
                None,
                None,
                None,
                None,
                Some(request_id),
                None,
                None,
                200,
                None,
            )
            .await
            .map_err(store_error)?;
        entries
            .into_iter()
            .filter(|entry| entry.source == "system" || entry.source == "node")
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    Ok(json!({
        "job": job_json(&job),
        "logs": logs.iter().map(job_log_json).collect::<Vec<_>>(),
        "trace": trace.iter().map(journal_entry_json).collect::<Vec<_>>(),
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
    request_id: Option<&str>,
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
            request_id,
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
    request_id: Option<&str>,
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
            "user {subscription_id} does not exist"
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

    let previous_node_ids = state
        .store
        .nodes_for(subscription_id)
        .await
        .map_err(store_error)?;
    let job = state
        .store
        .enqueue_job(
            "assignment.set",
            json!({
                "subscription_id": subscription_id,
                "node_ids": node_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }),
            Some(&principal.username),
            request_id,
            now,
        )
        .await
        .map_err(store_error)?;
    kick_jobs(state, now);
    Ok(json!({
        "subscription_id": subscription_id,
        "previous_node_ids": previous_node_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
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
        "payload": redacted_value(&job.payload),
        "status": job.status,
        "attempts": job.attempts,
        "replay_count": job.replay_count,
        "error": job.error,
        "result": job.result.as_ref().map(redacted_value),
        "requested_by": job.requested_by,
        "request_id": job.request_id,
        "actor_ip": job.actor_ip,
        "user_agent": job.user_agent,
        "client_type": job.client_type,
        "client_version": job.client_version,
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
        "context": log.context.as_ref().map(redacted_value),
        "actor": log.actor,
        "request_id": log.request_id,
        "actor_ip": log.actor_ip,
        "user_agent": log.user_agent,
        "client_type": log.client_type,
        "client_version": log.client_version,
        "status": log.status,
        "duration_ms": log.duration_ms,
        "error_code": log.error_code,
        "created_at": log.created_at,
    })
}

fn get_string_ids(input: &Map<String, Value>, name: &str) -> Result<Vec<String>, ActionError> {
    let value = input
        .get(name)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` must be an array")))?;
    if array.len() > 1000 {
        return Err(ActionError::bad_request(format!(
            "`{name}` may contain at most 1000 entries"
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    for value in array {
        let text = value
            .as_str()
            .ok_or_else(|| ActionError::bad_request(format!("`{name}` must contain strings")))?
            .trim();
        if text.is_empty() || text.chars().count() > 200 {
            return Err(ActionError::bad_request(format!(
                "`{name}` entries must be 1-200 characters"
            )));
        }
        ids.insert(text.to_owned());
    }
    Ok(ids.into_iter().collect())
}

fn ensure_known(
    ids: &[String],
    known: &std::collections::BTreeSet<String>,
    label: &str,
) -> Result<(), ActionError> {
    for id in ids {
        if !known.contains(id) {
            return Err(ActionError::bad_request(format!(
                "{label} {id} does not exist"
            )));
        }
    }
    Ok(())
}

async fn ensure_known_inbounds(state: &ApiState, ids: &[String]) -> Result<(), ActionError> {
    let known: std::collections::BTreeSet<String> = state
        .store
        .list_inbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|inbound| inbound.id)
        .collect();
    ensure_known(ids, &known, "inbound")
}

async fn ensure_known_outbounds(state: &ApiState, ids: &[String]) -> Result<(), ActionError> {
    let known: std::collections::BTreeSet<String> = state
        .store
        .list_outbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .map(|outbound| outbound.id)
        .collect();
    ensure_known(ids, &known, "outbound")
}

async fn ensure_subscription(state: &ApiState, id: u64) -> Result<(), ActionError> {
    if state
        .store
        .load_subscription(id)
        .await
        .map_err(store_error)?
        .is_none()
    {
        return Err(ActionError::not_found(format!("user {id} does not exist")));
    }
    Ok(())
}

fn validate_outbound(protocol: &str, settings: &Value) -> Result<(), ActionError> {
    if protocol != "direct" {
        if settings
            .get("device")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|device| !device.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(
                "outbound settings need a kernel `device`",
            ));
        }
        if settings
            .get("gateway")
            .is_some_and(|gateway| !gateway.is_string())
        {
            return Err(ActionError::bad_request(
                "outbound `gateway` must be a string",
            ));
        }
    }
    match protocol {
        "direct" => {}
        "wireguard" | "amneziawg" => {
            if settings
                .get("interface")
                .and_then(|interface| interface.get("private_key"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .is_none()
            {
                return Err(ActionError::bad_request(format!(
                    "{protocol} outbound settings need interface.private_key"
                )));
            }
        }
        "openvpn" | "l2tp" => {}
        _ => {
            return Err(ActionError::bad_request(
                "`protocol` must be direct, wireguard, amneziawg, openvpn, or l2tp",
            ));
        }
    }
    Ok(())
}

fn outbound_json(outbound: sheed_store::OutboundRecord) -> Value {
    json!({
        "outbound_id": outbound.id,
        "name": outbound.name,
        "protocol": outbound.protocol,
        "enabled": outbound.enabled,
        "generation": outbound.generation,
        "nodes": outbound.nodes,
        "created_at": outbound.created_at,
        "updated_at": outbound.updated_at,
    })
}

fn outbound_detail_json(outbound: sheed_store::OutboundRecord) -> Value {
    json!({
        "outbound_id": outbound.id,
        "name": outbound.name,
        "protocol": outbound.protocol,
        "settings": outbound.settings,
        "enabled": outbound.enabled,
        "generation": outbound.generation,
        "nodes": outbound.nodes,
        "created_at": outbound.created_at,
        "updated_at": outbound.updated_at,
    })
}

fn user_template_json(template: sheed_store::UserTemplateRecord) -> Value {
    json!({
        "template_id": template.template_id,
        "name": template.name,
        "description": template.description,
        "enabled": template.enabled,
        "quota_gb": template.quota_gb,
        "duration_h": template.duration_h,
        "device_limit": template.device_limit,
        "burnable": template.burnable,
        "inbound_ids": template.inbound_ids,
        "outbound_ids": template.outbound_ids,
        "created_at": template.created_at,
        "updated_at": template.updated_at,
    })
}

fn subscription_url(state: &ApiState, package: &sheed_store::PackageRecord) -> String {
    format!(
        "{}/sub/{}/{}",
        state.public_url, package.package_id, package.token
    )
}

fn package_json(state: &ApiState, package: &sheed_store::PackageRecord) -> Value {
    json!({
        "package_id": package.package_id,
        "template_id": package.template_id,
        "name": package.name,
        "description": package.description,
        "quota_gb": package.quota_gb,
        "duration_h": package.duration_h,
        "device_limit": package.device_limit,
        "burnable": package.burnable,
        "created_at": package.created_at,
        "revoked": package.revoked,
        "inbound_ids": package.inbound_ids,
        "outbound_ids": package.outbound_ids,
        "quota_ids": package.quota_ids,
        "subscription_url": subscription_url(state, package),
    })
}

fn subscription_access_json(state: &ApiState, access: sheed_store::SubscriptionAccess) -> Value {
    json!({
        "subscription_id": access.subscription_id,
        "fwmark": access.fwmark,
        "template_ids": access.template_ids,
        "packages": access
            .packages
            .iter()
            .map(|package| package_json(state, package))
            .collect::<Vec<_>>(),
        "inbound_ids": access.inbound_ids,
        "outbound_ids": access.outbound_ids,
        "routes": access.routes.into_iter().map(|route| json!({
            "inbound_id": route.inbound_id,
            "outbound_id": route.outbound_id,
            "fwmark": route.fwmark,
        })).collect::<Vec<_>>(),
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
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let token = get_str(input, "token")?;
    let target_name = get_str(input, "target")?;
    let target =
        match target_name {
            "bootstrap" => RedeemTarget::BootstrapFor(principal.user_id),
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

async fn list_outbounds(state: &ApiState) -> Result<Value, ActionError> {
    let outbounds = state.store.list_outbounds().await.map_err(store_error)?;
    Ok(json!({
        "outbounds": outbounds.into_iter().map(outbound_json).collect::<Vec<_>>()
    }))
}

async fn get_outbound(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let id = get_str(input, "outbound_id")?;
    let outbound = state
        .store
        .list_outbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|outbound| outbound.id == id)
        .ok_or_else(|| ActionError::not_found("outbound not found"))?;
    Ok(outbound_detail_json(outbound))
}

async fn import_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let settings = input
        .get("settings")
        .cloned()
        .ok_or_else(|| ActionError::bad_request("`settings` is required"))?;
    if !settings.is_object() {
        return Err(ActionError::bad_request("`settings` must be a JSON object"));
    }
    let protocol = get_str(input, "protocol")?;
    validate_outbound(protocol, &settings)?;
    let nodes = get_node_ids(input)?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let outbound = state
        .store
        .upsert_outbound(
            OutboundInput {
                id: get_optional_string(input, "outbound_id")?,
                name: get_str(input, "name")?.to_owned(),
                protocol: protocol.to_owned(),
                settings,
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                nodes,
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(outbound_json(outbound))
}

async fn assign_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_str(input, "outbound_id")?.to_owned();
    let nodes: Vec<String> = get_node_ids(input)?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let outbound = state
        .store
        .set_outbound_nodes(&id, &nodes, now)
        .await
        .map_err(store_error)?;
    Ok(outbound_json(outbound))
}

async fn set_outbound_enabled(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_str(input, "outbound_id")?.to_owned();
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| ActionError::bad_request("`enabled` is required"))?;
    let outbound = state
        .store
        .set_outbound_enabled(&id, enabled, now)
        .await
        .map_err(store_error)?;
    Ok(outbound_json(outbound))
}

async fn delete_outbound(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_str(input, "outbound_id")?;
    state.store.delete_outbound(id).await.map_err(store_error)?;
    Ok(json!({ "outbound_id": id, "deleted": true }))
}

async fn list_user_templates(state: &ApiState) -> Result<Value, ActionError> {
    let templates = state
        .store
        .list_user_templates()
        .await
        .map_err(store_error)?;
    Ok(json!({
        "templates": templates.into_iter().map(user_template_json).collect::<Vec<_>>()
    }))
}

async fn get_user_template(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_str(input, "template_id")?;
    let template = state
        .store
        .list_user_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|template| template.template_id == id)
        .ok_or_else(|| ActionError::not_found("user template not found"))?;
    Ok(user_template_json(template))
}

async fn import_user_template(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let inbound_ids = get_string_ids(input, "inbound_ids")?;
    let outbound_ids = get_string_ids(input, "outbound_ids")?;
    ensure_known_inbounds(state, &inbound_ids).await?;
    ensure_known_outbounds(state, &outbound_ids).await?;
    let template = state
        .store
        .upsert_user_template(
            UserTemplateInput {
                template_id: get_optional_string(input, "template_id")?,
                name: get_str(input, "name")?.to_owned(),
                description: get_optional_string(input, "description")?.unwrap_or_default(),
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                quota_gb: input.get("quota_gb").and_then(Value::as_u64).unwrap_or(0),
                duration_h: u16::try_from(
                    input.get("duration_h").and_then(Value::as_u64).unwrap_or(0),
                )
                .map_err(|_| ActionError::bad_request("duration_h is out of range"))?,
                device_limit: u8::try_from(
                    input
                        .get("device_limit")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                )
                .map_err(|_| ActionError::bad_request("device_limit is out of range"))?,
                burnable: input
                    .get("burnable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                inbound_ids,
                outbound_ids,
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(user_template_json(template))
}

async fn set_user_template_access(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_str(input, "template_id")?;
    let inbound_ids = get_string_ids(input, "inbound_ids")?;
    let outbound_ids = get_string_ids(input, "outbound_ids")?;
    ensure_known_inbounds(state, &inbound_ids).await?;
    ensure_known_outbounds(state, &outbound_ids).await?;
    let template = state
        .store
        .set_user_template_access(id, &inbound_ids, &outbound_ids, now)
        .await
        .map_err(store_error)?;
    Ok(user_template_json(template))
}

async fn delete_user_template(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_str(input, "template_id")?;
    state
        .store
        .delete_user_template(id)
        .await
        .map_err(store_error)?;
    Ok(json!({ "template_id": id, "deleted": true }))
}

async fn get_subscription_access(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    ensure_subscription(state, id).await?;
    let access = state
        .store
        .subscription_access(id)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}

async fn list_subscription_devices(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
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

/// Rotate the public bearer token for one package.
async fn rotate_package_token(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let package_id = get_str(input, "package_id")?;
    let current = state
        .store
        .package(package_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("package not found"))?;
    if current.revoked {
        return Err(ActionError::bad_request("package is revoked"));
    }
    let token = format!("{}{}", sheed_id::new(), sheed_id::new());
    let package = state
        .store
        .rotate_package_token(package_id, &token)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("package not found"))?;
    notify_subscription(
        state,
        package.subscription_id,
        "subscription.url_rotated",
        "info",
        format!("User #{} rotated a package URL", package.subscription_id),
        Some(format!("Package {}", package.package_id)),
        json!({
            "subscription_id": package.subscription_id,
            "package_id": package.package_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "package_id": package.package_id,
        "subscription_url": subscription_url(state, &package),
    }))
}

/// Issue one user template as a package on a subscription.
///
/// The template supplies access and default quota terms. A package gets its
/// own stable id, subscription URL, materialized inbounds/outbounds, and an
/// initial quota when the template has a data allowance.
async fn add_package(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let subscription_id = get_u64(input, "subscription_id")?;
    ensure_subscription(state, subscription_id).await?;
    let template_id = get_str(input, "template_id")?.to_owned();
    let template = state
        .store
        .list_user_templates()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|template| template.template_id == template_id)
        .ok_or_else(|| ActionError::not_found("user template not found"))?;
    if !template.enabled {
        return Err(ActionError::bad_request("user template is disabled"));
    }

    let quota_id = if template.quota_gb > 0 {
        let gb = u32::try_from(template.quota_gb)
            .map_err(|_| ActionError::bad_request("template quota is too large"))?;
        let duration_h = if template.duration_h == 0 {
            720
        } else {
            template.duration_h
        };
        let terms = Quota {
            amount: Amount::Quota { gb },
            schedule: None,
            duration_h,
            device_limit: template.device_limit,
            priority: 0,
            burnable: template.burnable,
        };
        let persisted = state
            .store
            .activate(subscription_id, terms, now)
            .await
            .map_err(store_error)?
            .ok_or_else(|| ActionError::not_found("subscription not found"))?;
        persisted
            .subscription
            .quotas()
            .last()
            .map(|quota| quota.id())
    } else {
        None
    };

    // Two ULIDs give roughly 260 bits of entropy for the URL bearer token.
    let token = format!("{}{}", sheed_id::new(), sheed_id::new());
    let package = state
        .store
        .add_package(subscription_id, &template_id, quota_id, &token, now)
        .await
        .map_err(store_error)?;

    // Provision credentials for inbounds the package allows. The panel owns the
    // record either way: it generates what it can derive and otherwise stores
    // the values an admin supplied through the panel.
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut wireguard_private = state
        .store
        .subscription_wireguard_private(subscription_id)
        .await
        .map_err(store_error)?;
    for inbound_id in &package.inbound_ids {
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
            crate::provision::generate(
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
                    &package.package_id,
                    now,
                )
                .await
                .map_err(store_error)?;
        }
    }
    let access = state
        .store
        .subscription_access(subscription_id)
        .await
        .map_err(store_error)?;
    if access.routes.is_empty()
        && let Some(outbound_id) = package.outbound_ids.first()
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
        "subscription.package_added",
        "info",
        format!("User #{subscription_id} added package {}", template.name),
        Some(format!("Package {}", package.package_id)),
        json!({
            "subscription_id": subscription_id,
            "package_id": package.package_id,
            "template_id": template_id,
            "quota_id": quota_id,
        }),
        now,
    )
    .await;
    Ok(json!({
        "package": package_json(state, &package),
        "subscription_url": subscription_url(state, &package),
    }))
}

/// Credentials for a package's OpenVPN user. The panel issues the client
/// certificate when the inbound's auth mode needs one and allocates the next
/// free tunnel address.
fn openvpn_credentials(
    state: &ApiState,
    subscription_id: u64,
    settings: &Value,
    used: &[Value],
) -> Option<Value> {
    let mode = crate::openvpn::AuthMode::from_settings(settings);
    if mode == crate::openvpn::AuthMode::None {
        return None;
    }
    let username = format!("u{subscription_id}");
    let mut credentials = json!({ "username": username });
    if mode.needs_user_pass() {
        credentials["password"] = json!(format!("{}{}", sheed_id::new(), sheed_id::new()));
    }
    if mode.needs_client_cert() {
        let ca = crate::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir).ok()?;
        let cert = ca.issue_client(&username).ok()?;
        if let Some(object) = credentials.as_object_mut() {
            object.insert("client_cert_pem".into(), json!(cert.cert_pem));
            object.insert("client_key_pem".into(), json!(cert.key_pem));
        }
    }
    credentials["ip"] = json!(openvpn_next_ip(settings, used)?);
    Some(credentials)
}

/// Allocate the next free host in the OpenVPN server's /24 pool.
fn openvpn_next_ip(settings: &Value, used: &[Value]) -> Option<String> {
    let server = settings.get("server")?.as_str()?;
    let mut parts = server.split_whitespace();
    let network: std::net::Ipv4Addr = parts.next()?.parse().ok()?;
    let netmask: std::net::Ipv4Addr = parts.next()?.parse().ok()?;
    if netmask != std::net::Ipv4Addr::new(255, 255, 255, 0) {
        return None;
    }
    let taken: std::collections::BTreeSet<std::net::Ipv4Addr> = used
        .iter()
        .filter_map(|credentials| credentials.get("ip")?.as_str()?.parse().ok())
        .collect();
    let start = u32::from(network).checked_add(2)?;
    let end = u32::from(network).checked_add(254)?;
    (start..=end)
        .map(std::net::Ipv4Addr::from)
        .find(|ip| !taken.contains(ip))
        .map(|ip| ip.to_string())
}

async fn revoke_package(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let package_id = get_str(input, "package_id")?.to_owned();
    let package = state
        .store
        .package(&package_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("package not found"))?;
    let subscription_id = state
        .store
        .revoke_package(&package_id, now)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found("package not found"))?;

    // Drop credentials for inbounds this subscription no longer has through
    // any package or explicit access binding.
    let access = state
        .store
        .subscription_access(subscription_id)
        .await
        .map_err(store_error)?;
    for inbound_id in &package.inbound_ids {
        if !access.inbound_ids.contains(inbound_id) {
            state
                .store
                .delete_inbound_user(inbound_id, subscription_id, now)
                .await
                .map_err(store_error)?;
        }
    }
    Ok(json!({
        "package_id": package_id,
        "subscription_id": subscription_id,
        "revoked": true,
    }))
}

async fn set_subscription_access(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    ensure_subscription(state, id).await?;
    let inbound_ids = get_string_ids(input, "inbound_ids")?;
    let outbound_ids = get_string_ids(input, "outbound_ids")?;
    ensure_known_inbounds(state, &inbound_ids).await?;
    ensure_known_outbounds(state, &outbound_ids).await?;
    let access = state
        .store
        .set_subscription_access(id, &inbound_ids, &outbound_ids, now)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}

async fn clear_subscription_route(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    ensure_subscription(state, id).await?;
    let inbound_id = get_optional_string(input, "inbound_id")?;
    let access = state
        .store
        .delete_subscription_route(id, inbound_id.as_deref(), now)
        .await
        .map_err(store_error)?;
    Ok(subscription_access_json(state, access))
}

async fn set_subscription_route(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_u64(input, "subscription_id")?;
    ensure_subscription(state, id).await?;
    let outbound_id = get_str(input, "outbound_id")?.to_owned();
    let inbound_id = get_optional_string(input, "inbound_id")?;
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

async fn list_inbounds(state: &ApiState) -> Result<Value, ActionError> {
    let inbounds = state.store.list_inbounds().await.map_err(store_error)?;
    let mut outbounds: std::collections::BTreeMap<String, Vec<(String, bool)>> =
        std::collections::BTreeMap::new();
    for (inbound_id, outbound_id, enabled) in state
        .store
        .inbound_route_outbounds()
        .await
        .map_err(store_error)?
    {
        outbounds
            .entry(inbound_id)
            .or_default()
            .push((outbound_id, enabled));
    }
    Ok(json!({
        "inbounds": inbounds.into_iter().map(|inbound| {
            let routes = outbounds.remove(&inbound.id).unwrap_or_default();
            inbound_json_with_outbounds(inbound, &routes)
        }).collect::<Vec<_>>()
    }))
}

async fn get_inbound(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let id = get_str(input, "inbound_id")?;
    let inbound = state
        .store
        .list_inbounds()
        .await
        .map_err(store_error)?
        .into_iter()
        .find(|inbound| inbound.id == id)
        .ok_or_else(|| ActionError::not_found("inbound not found"))?;
    Ok(inbound_detail_json(inbound))
}

async fn import_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let settings = input
        .get("settings")
        .cloned()
        .ok_or_else(|| ActionError::bad_request("`settings` is required"))?;
    if !settings.is_object() {
        return Err(ActionError::bad_request("`settings` must be a JSON object"));
    }
    let nodes = get_node_ids(input)?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let users = parse_inbound_users(input)?;
    let protocol = get_str(input, "protocol")?;
    // The panel owns the OpenVPN trust domain: create the CA on first use,
    // issue the server certificate, and issue any missing client certificates.
    let (settings, users) = if protocol == "openvpn" {
        let settings = ensure_openvpn_certificates(state, settings, get_str(input, "name")?)?;
        let users = ensure_openvpn_user_certificates(state, &settings, users)?;
        (settings, users)
    } else if protocol == "shadowsocks" {
        (ensure_shadowsocks_server_key(settings), users)
    } else {
        (settings, users)
    };
    validate_inbound(protocol, &settings, &users)?;
    let inbound = state
        .store
        .upsert_inbound(
            InboundInput {
                id: get_optional_string(input, "inbound_id")?,
                name: get_str(input, "name")?.to_owned(),
                protocol: protocol.to_owned(),
                settings,
                enabled: input
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                nodes,
                users,
            },
            now,
        )
        .await
        .map_err(store_error)?;
    Ok(inbound_json(inbound))
}

async fn assign_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_str(input, "inbound_id")?.to_owned();
    let nodes: Vec<String> = get_node_ids(input)?
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let inbound = state
        .store
        .set_inbound_nodes(&id, &nodes, now)
        .await
        .map_err(store_error)?;
    Ok(inbound_json(inbound))
}

async fn set_inbound_enabled(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = get_str(input, "inbound_id")?.to_owned();
    let enabled = input
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| ActionError::bad_request("`enabled` is required"))?;
    let inbound = state
        .store
        .set_inbound_enabled(&id, enabled, now)
        .await
        .map_err(store_error)?;
    Ok(inbound_json(inbound))
}

async fn delete_inbound(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = get_str(input, "inbound_id")?;
    state.store.delete_inbound(id).await.map_err(store_error)?;
    Ok(json!({ "inbound_id": id, "deleted": true }))
}

fn parse_inbound_users(input: &Map<String, Value>) -> Result<Vec<InboundUserInput>, ActionError> {
    let value = input
        .get("users")
        .ok_or_else(|| ActionError::bad_request("`users` is required"))?;
    let array = value
        .as_array()
        .ok_or_else(|| ActionError::bad_request("`users` must be an array"))?;
    let mut users = Vec::with_capacity(array.len());
    for item in array {
        let object = item
            .as_object()
            .ok_or_else(|| ActionError::bad_request("`users` entries must be objects"))?;
        let subscription_id = object
            .get("subscription_id")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                ActionError::bad_request("each user needs an integer `subscription_id`")
            })?;
        let credentials = object
            .get("credentials")
            .cloned()
            .ok_or_else(|| ActionError::bad_request("each user needs `credentials` JSON"))?;
        if !credentials.is_object() {
            return Err(ActionError::bad_request(
                "each user's `credentials` must be a JSON object",
            ));
        }
        users.push(InboundUserInput {
            subscription_id,
            credentials,
            enabled: object
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        });
    }
    Ok(users)
}

/// Create a Shadowsocks identity key when the admin left `server_psk` empty.
fn ensure_shadowsocks_server_key(mut settings: Value) -> Value {
    let method = settings
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(key_len) = crate::provision::shadowsocks_key_len(method) else {
        return settings;
    };
    let present = settings
        .get("server_psk")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if !present && let Some(object) = settings.as_object_mut() {
        object.insert(
            "server_psk".into(),
            json!(crate::provision::random_key(key_len)),
        );
    }
    settings
}

fn ensure_openvpn_certificates(
    state: &ApiState,
    mut settings: Value,
    name: &str,
) -> Result<Value, ActionError> {
    let mode = crate::openvpn::AuthMode::from_settings(&settings);
    let object = settings
        .as_object_mut()
        .ok_or_else(|| ActionError::bad_request("`settings` must be a JSON object"))?;
    if object.contains_key("auth_mode") {
        object.insert("client_cert".into(), json!(mode.needs_client_cert()));
    } else {
        // Backward compatible default for inbounds that predate auth_mode.
        object.entry("client_cert").or_insert(json!(true));
    }
    if object
        .get("tls_crypt_key")
        .and_then(Value::as_str)
        .is_none_or(|value| value.trim().is_empty())
    {
        object.insert(
            "tls_crypt_key".into(),
            json!(crate::openvpn::generate_tls_crypt_key()),
        );
    }
    if object
        .get("ca_pem")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty())
    {
        return Ok(settings);
    }
    let ca = crate::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir)
        .map_err(|error| ActionError::unavailable(format!("loading the OpenVPN CA: {error:#}")))?;
    let server = ca.issue_server(name).map_err(|error| {
        ActionError::unavailable(format!("issuing the OpenVPN server certificate: {error:#}"))
    })?;
    object.insert("ca_pem".into(), json!(ca.cert_pem()));
    object.insert("cert_pem".into(), json!(server.cert_pem));
    object.insert("key_pem".into(), json!(server.key_pem));
    Ok(settings)
}

/// Issue panel-owned client certificates for OpenVPN users that need one.
fn ensure_openvpn_user_certificates(
    state: &ApiState,
    settings: &Value,
    users: Vec<InboundUserInput>,
) -> Result<Vec<InboundUserInput>, ActionError> {
    let mode = crate::openvpn::AuthMode::from_settings(settings);
    if !mode.needs_client_cert() {
        return Ok(users);
    }
    let ca = crate::openvpn::OpenVpnCa::load_or_generate(&state.certs_dir)
        .map_err(|error| ActionError::unavailable(format!("loading the OpenVPN CA: {error:#}")))?;
    let mut out = Vec::with_capacity(users.len());
    for mut user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "OpenVPN user {} needs a username",
                    user.subscription_id
                ))
            })?
            .to_owned();
        let has_cert = user
            .credentials
            .get("client_cert_pem")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty());
        let has_key = user
            .credentials
            .get("client_key_pem")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.trim().is_empty());
        if !(has_cert && has_key) {
            let cert = ca.issue_client(&username).map_err(|error| {
                ActionError::unavailable(format!(
                    "issuing the OpenVPN client certificate for {username}: {error:#}"
                ))
            })?;
            let object = user.credentials.as_object_mut().ok_or_else(|| {
                ActionError::bad_request("OpenVPN user credentials must be an object")
            })?;
            object.insert("client_cert_pem".into(), json!(cert.cert_pem));
            object.insert("client_key_pem".into(), json!(cert.key_pem));
        }
        out.push(user);
    }
    Ok(out)
}

fn validate_inbound(
    protocol: &str,
    settings: &Value,
    users: &[InboundUserInput],
) -> Result<(), ActionError> {
    match protocol {
        "wireguard" | "amneziawg" => validate_wireguard(settings, users),
        "openvpn" => validate_openvpn(settings, users),
        "shadowsocks" => validate_shadowsocks(settings, users),
        "hysteria2" => validate_hysteria2(settings, users),
        "trojan" => trojan::validate_trojan(settings, users),
        "socks" | "http" | "mixed" => validate_proxy(settings, users),
        "l2tp" => validate_l2tp(settings, users),
        "l2tp-ipsec" => validate_l2tp_ipsec(settings, users),
        "ikev2" => validate_ikev2(settings, users),
        _ => Err(ActionError::bad_request(
            "`protocol` must be wireguard, amneziawg, shadowsocks, hysteria2, trojan, socks, http, mixed, openvpn, l2tp, l2tp-ipsec, or ikev2",
        )),
    }?;
    crate::xray::validate_settings(settings).map_err(ActionError::bad_request)
}

fn validate_wireguard(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    let interface = settings
        .get("interface")
        .and_then(Value::as_object)
        .ok_or_else(|| ActionError::bad_request("WireGuard settings need an `interface` object"))?;
    for field in ["private_key", "address"] {
        if interface
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "WireGuard settings need interface.{field}"
            )));
        }
    }
    for user in users {
        for field in ["public_key", "allowed_ips"] {
            if user
                .credentials
                .get(field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_none()
            {
                return Err(ActionError::bad_request(format!(
                    "WireGuard user {} needs credentials.{field}",
                    user.subscription_id
                )));
            }
        }
    }
    Ok(())
}

fn validate_openvpn(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "OpenVPN settings need `port` between 1 and 65535",
        ));
    }
    if settings
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_none()
    {
        return Err(ActionError::bad_request("OpenVPN settings need `server`"));
    }
    // Material can be a path on the node (`ca`) or PEM issued by the panel
    // (`ca_pem`); at least one is required for each.
    for field in ["ca", "cert", "key"] {
        let path = settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        let pem = settings
            .get(format!("{field}_pem"))
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty());
        if !path && !pem {
            return Err(ActionError::bad_request(format!(
                "OpenVPN settings need `{field}` or `{field}_pem`"
            )));
        }
    }
    let mode = crate::openvpn::AuthMode::from_settings(settings);
    if mode.needs_client_cert()
        && !settings
            .get("client_cert")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return Err(ActionError::bad_request(
            "OpenVPN auth_mode `cert`/`both` needs `client_cert: true`",
        ));
    }
    if mode == crate::openvpn::AuthMode::None {
        return Ok(());
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "OpenVPN user {} needs a username",
                    user.subscription_id
                ))
            })?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "OpenVPN repeats username {username}"
            )));
        }
        if user
            .credentials
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "OpenVPN user {username} needs a valid IPv4 `ip`"
            )));
        }
        if mode.needs_user_pass() {
            let has_hash = user
                .credentials
                .get("password_sha256")
                .and_then(Value::as_str)
                .is_some_and(|hash| {
                    hash.len() == 64 && hash.chars().all(|ch| ch.is_ascii_hexdigit())
                });
            let has_password = user
                .credentials
                .get("password")
                .and_then(Value::as_str)
                .is_some();
            if !has_hash && !has_password {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs password or password_sha256"
                )));
            }
        }
        if mode.needs_client_cert() {
            let has_cert = user
                .credentials
                .get("client_cert_pem")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            let has_key = user
                .credentials
                .get("client_key_pem")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            if !(has_cert && has_key) {
                return Err(ActionError::bad_request(format!(
                    "OpenVPN user {username} needs a client certificate"
                )));
            }
        }
    }
    Ok(())
}

fn validate_l2tp(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "L2TP settings need `port` between 1 and 65535",
        ));
    }
    for field in ["gateway", "pool"] {
        if settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP settings need `{field}`"
            )));
        }
    }
    if settings
        .get("gateway")
        .and_then(Value::as_str)
        .and_then(|gateway| gateway.parse::<std::net::Ipv4Addr>().ok())
        .is_none()
    {
        return Err(ActionError::bad_request(
            "L2TP settings need a valid IPv4 `gateway`",
        ));
    }
    let mut usernames = std::collections::BTreeSet::new();
    let mut ips = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "L2TP user {} needs a username",
                    user.subscription_id
                ))
            })?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "L2TP repeats username {username}"
            )));
        }
        if user
            .credentials
            .get("password")
            .and_then(Value::as_str)
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP user {username} needs a password"
            )));
        }
        let ip = user
            .credentials
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            .ok_or_else(|| {
                ActionError::bad_request(format!("L2TP user {username} needs a valid IPv4 `ip`"))
            })?;
        if !ips.insert(ip) {
            return Err(ActionError::bad_request(format!(
                "L2TP repeats IP address {ip}"
            )));
        }
    }
    Ok(())
}

fn validate_l2tp_ipsec(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    validate_l2tp(settings, users)?;
    let ipsec = settings
        .get("ipsec")
        .and_then(Value::as_object)
        .ok_or_else(|| ActionError::bad_request("L2TP/IPsec settings need an `ipsec` object"))?;
    for field in ["server_id", "psk"] {
        if ipsec
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "L2TP/IPsec settings need ipsec.{field}"
            )));
        }
    }
    Ok(())
}

fn validate_ikev2(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    for field in ["server_id", "pool", "cert", "key", "ca"] {
        if settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "IKEv2 settings need `{field}`"
            )));
        }
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "IKEv2 user {} needs a username",
                    user.subscription_id
                ))
            })?;
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "IKEv2 repeats username {username}"
            )));
        }
        if user
            .credentials
            .get("password")
            .and_then(Value::as_str)
            .is_none()
        {
            return Err(ActionError::bad_request(format!(
                "IKEv2 user {username} needs a password"
            )));
        }
    }
    Ok(())
}

fn validate_shadowsocks(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    let method = settings
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request("Shadowsocks settings need `method`"))?;
    let key_len = crate::provision::shadowsocks_key_len(method).ok_or_else(|| {
        ActionError::bad_request(
            "Shadowsocks `method` must be 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm",
        )
    })?;
    let port = settings
        .get("port")
        .and_then(Value::as_u64)
        .filter(|port| (1..=u16::MAX as u64).contains(port))
        .ok_or_else(|| {
            ActionError::bad_request("Shadowsocks settings need `port` between 1 and 65535")
        })?;
    if let Some(transport) = settings.get("transport") {
        let transport = transport
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `transport` must be a string"))?;
        if matches!(transport, "websocket" | "ws" | "v2ray-plugin") {
            let ws = settings
                .get("ws")
                .ok_or_else(|| ActionError::bad_request("Shadowsocks WS settings need `ws`"))?;
            let ws: sheed_control::WsTransport =
                serde_json::from_value(ws.clone()).map_err(|error| {
                    ActionError::bad_request(format!("invalid Shadowsocks `ws` settings: {error}"))
                })?;
            ws.validate()
                .map_err(|error| ActionError::bad_request(error.to_string()))?;
            if ws.upstream_port == Some(u16::try_from(port).unwrap_or(0)) {
                return Err(ActionError::bad_request(
                    "Shadowsocks `ws.upstream_port` must differ from `port`",
                ));
            }
        } else if transport != "tcp" {
            return Err(ActionError::bad_request(
                "Shadowsocks `transport` must be tcp or websocket",
            ));
        }
    }
    let server_psk = settings
        .get("server_psk")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ActionError::bad_request("Shadowsocks settings need `server_psk`"))?;
    if !crate::provision::shadowsocks_key_valid(server_psk, key_len) {
        return Err(ActionError::bad_request(format!(
            "Shadowsocks `server_psk` must be base64 of {key_len} bytes"
        )));
    }
    if let Some(mtu) = settings.get("mtu") {
        let mtu = mtu
            .as_u64()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `mtu` must be an integer"))?;
        if !(576..=9000).contains(&mtu) {
            return Err(ActionError::bad_request(
                "Shadowsocks `mtu` must be between 576 and 9000",
            ));
        }
    }
    if let Some(listen) = settings.get("listen") {
        let listen = listen
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Shadowsocks `listen` must be a string"))?;
        if listen.chars().any(char::is_whitespace) {
            return Err(ActionError::bad_request(
                "Shadowsocks `listen` must not contain whitespace",
            ));
        }
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Shadowsocks user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            return Err(ActionError::bad_request(format!(
                "Shadowsocks username {username} contains unsupported characters"
            )));
        }
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Shadowsocks username {username}"
            )));
        }
        let u_psk = user
            .credentials
            .get("u_psk")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Shadowsocks user {username} needs credentials.u_psk"
                ))
            })?;
        if !crate::provision::shadowsocks_key_valid(u_psk, key_len) {
            return Err(ActionError::bad_request(format!(
                "Shadowsocks user {username} u_psk must be base64 of {key_len} bytes"
            )));
        }
    }
    Ok(())
}

fn validate_proxy(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "SOCKS/HTTP settings need `port` between 1 and 65535",
        ));
    }
    if let Some(listen) = settings.get("listen") {
        let listen = listen
            .as_str()
            .ok_or_else(|| ActionError::bad_request("proxy `listen` must be a string"))?;
        if listen.chars().any(char::is_whitespace) {
            return Err(ActionError::bad_request(
                "proxy `listen` must not contain whitespace",
            ));
        }
    }
    let auth = settings
        .get("auth")
        .and_then(Value::as_str)
        .unwrap_or("none");
    if !matches!(auth, "none" | "userpass") {
        return Err(ActionError::bad_request(
            "proxy `auth` must be `none` or `userpass`",
        ));
    }
    if auth == "userpass" {
        let mut usernames = std::collections::BTreeSet::new();
        for user in users {
            let username = user
                .credentials
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    ActionError::bad_request(format!(
                        "proxy user {} needs credentials.username",
                        user.subscription_id
                    ))
                })?;
            if username.len() > 64
                || !username
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
            {
                return Err(ActionError::bad_request(format!(
                    "proxy username {username} contains unsupported characters"
                )));
            }
            if !usernames.insert(username.to_owned()) {
                return Err(ActionError::bad_request(format!(
                    "duplicate proxy username {username}"
                )));
            }
            if user
                .credentials
                .get("password")
                .and_then(Value::as_str)
                .is_none_or(|value| value.is_empty())
            {
                return Err(ActionError::bad_request(format!(
                    "proxy user {username} needs credentials.password"
                )));
            }
        }
    }
    Ok(())
}

fn validate_hysteria2(settings: &Value, users: &[InboundUserInput]) -> Result<(), ActionError> {
    if settings
        .get("port")
        .and_then(Value::as_u64)
        .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
    {
        return Err(ActionError::bad_request(
            "Hysteria 2 settings need `port` between 1 and 65535",
        ));
    }
    let present = |field: &str| {
        settings
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|value| !value.is_empty())
    };
    let has_pem = present("cert_pem") && present("key_pem");
    let has_path = present("cert") && present("key");
    if !has_pem && !has_path {
        return Err(ActionError::bad_request(
            "Hysteria 2 settings need cert_pem/key_pem or cert/key",
        ));
    }
    if let Some(obfs) = settings.get("obfs") {
        let obfs = obfs
            .as_str()
            .ok_or_else(|| ActionError::bad_request("Hysteria 2 `obfs` must be a string"))?;
        if !obfs.eq_ignore_ascii_case("salamander") {
            return Err(ActionError::bad_request(
                "Hysteria 2 `obfs` must be `salamander`",
            ));
        }
        if settings
            .get("obfs_password")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_none_or(|value| value.is_empty())
        {
            return Err(ActionError::bad_request(
                "Hysteria 2 salamander needs `obfs_password`",
            ));
        }
    }
    let mut usernames = std::collections::BTreeSet::new();
    for user in users {
        let username = user
            .credentials
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Hysteria 2 user {} needs credentials.username",
                    user.subscription_id
                ))
            })?;
        if username.len() > 64
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "_-@.".contains(ch))
        {
            return Err(ActionError::bad_request(format!(
                "Hysteria 2 username {username} contains unsupported characters"
            )));
        }
        if !usernames.insert(username.to_owned()) {
            return Err(ActionError::bad_request(format!(
                "duplicate Hysteria 2 username {username}"
            )));
        }
        let password = user
            .credentials
            .get("password")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ActionError::bad_request(format!(
                    "Hysteria 2 user {username} needs credentials.password"
                ))
            })?;
        if password.len() > 128 {
            return Err(ActionError::bad_request(format!(
                "Hysteria 2 password for {username} is too long"
            )));
        }
    }
    Ok(())
}

fn inbound_detail_json(inbound: sheed_store::InboundRecord) -> Value {
    json!({
        "inbound_id": inbound.id,
        "name": inbound.name,
        "protocol": inbound.protocol,
        "enabled": inbound.enabled,
        "generation": inbound.generation,
        "settings": inbound.settings,
        "nodes": inbound.nodes,
        "users": inbound.users.into_iter().map(|user| json!({
            "subscription_id": user.subscription_id,
            "credentials": user.credentials,
            "enabled": user.enabled,
        })).collect::<Vec<_>>(),
        "created_at": inbound.created_at,
        "updated_at": inbound.updated_at,
    })
}

fn inbound_json(inbound: sheed_store::InboundRecord) -> Value {
    inbound_json_with_outbounds(inbound, &[])
}

fn inbound_json_with_outbounds(
    inbound: sheed_store::InboundRecord,
    outbounds: &[(String, bool)],
) -> Value {
    json!({
        "outbounds": outbounds.iter().map(|(id, enabled)| json!({
            "outbound_id": id,
            "enabled": enabled,
        })).collect::<Vec<_>>(),
        "inbound_id": inbound.id,
        "name": inbound.name,
        "protocol": inbound.protocol,
        "enabled": inbound.enabled,
        "generation": inbound.generation,
        "nodes": inbound.nodes,
        "users": inbound.users.len(),
        "enabled_users": inbound.users.iter().filter(|user| user.enabled).count(),
        "created_at": inbound.created_at,
        "updated_at": inbound.updated_at,
    })
}

async fn list_nodes(state: &ApiState) -> Result<Value, ActionError> {
    let nodes = state.store.list_nodes().await.map_err(store_error)?;
    let live: std::collections::BTreeMap<_, _> = state
        .live
        .snapshot()
        .nodes
        .into_iter()
        .map(|node| (node.node_id, node))
        .collect();
    Ok(json!({
        "nodes": nodes.into_iter().map(|node| {
            let live = live.get(&node.id);
            let applied = live.and_then(|node| node.state.as_ref());
            json!({
                "node_id": node.id.to_string(),
                "revoked": node.revoked,
                "created_at": node.created_at,
                "last_seen_at": node.last_seen_at,
                "cert_fingerprint": node.cert_fingerprint,
                "address": node.address,
                "display_name": node.display_name,
                "country": node.country,
                "country_name": node.country_name,
                "online": live.is_some_and(|node| node.online),
                "applied_policy_generation": applied.map(|state| state.applied_policy_generation),
                "applied_inbound_generation": applied.map(|state| state.applied_inbound_generation),
                "expected_policy_generation": live.and_then(|node| node.expected_policy_generation),
                "policy_matches": live.and_then(|node| node.policy_matches),
                "last_error": applied.and_then(|state| state.last_error.clone()),
                "apply_ms": applied.map(|state| state.apply_ms),
                "blackholed_routes": applied.map(|state| state.blackholed_routes),
                "cores": applied.map(|state| state.capabilities.cores.clone()).unwrap_or_default(),
                "core_health": live.map(|node| node.cores.clone()).unwrap_or_default(),
                "features": applied.map(|state| state.capabilities.features.clone()).unwrap_or_default(),
            })
        }).collect::<Vec<_>>()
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

async fn enroll_node(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let name = get_str(input, "name")?.trim().to_owned();
    if name.is_empty() {
        return Err(ActionError::bad_request("`name` must not be empty"));
    }
    let address = get_optional_string(input, "address")?;
    let dns_names = match input.get("dns_names") {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or_else(|| ActionError::bad_request("`dns_names` must be a JSON array"))?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| ActionError::bad_request("`dns_names` entries must be strings"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    let node_id = sheed_id::new();
    let token = format!("{}{}", sheed_id::new(), sheed_id::new());
    let ca_path = state.certs_dir.join("ca.crt");
    let key_path = crate::node_ca_key_path(&state.certs_dir);
    let ca_pem = std::fs::read_to_string(&ca_path).map_err(|error| {
        ActionError::unavailable(format!("reading {}: {error}", ca_path.display()))
    })?;
    let key_pem = std::fs::read_to_string(&key_path).map_err(|error| {
        ActionError::unavailable(format!("reading {}: {error}", key_path.display()))
    })?;
    let ca = sheed_transport::certs::GeneratedCa::from_pem(&ca_pem, &key_pem)
        .map_err(|error| ActionError::unavailable(format!("loading the panel CA: {error}")))?;
    let extra = dns_names.iter().map(String::as_str).collect::<Vec<_>>();
    let certificate = ca.issue_node(node_id, &extra).map_err(|error| {
        ActionError::unavailable(format!("issuing the node certificate: {error}"))
    })?;
    let fingerprint = hex::encode(certificate.fingerprint);
    let bundle = state
        .certs_dir
        .join("issued")
        .join(format!("node-{node_id}"));
    let cert_path = bundle.join("node.crt");
    let key_file = bundle.join("node.key");
    let ca_file = bundle.join("ca.crt");
    let token_file = bundle.join("token");
    let readme_file = bundle.join("README");
    write_private_file(&cert_path, certificate.cert_pem.as_bytes())?;
    write_private_file(&key_file, certificate.key_pem.as_bytes())?;
    write_private_file(&ca_file, ca.cert_pem.as_bytes())?;
    write_private_file(&token_file, token.as_bytes())?;
    let control_host = panel_control_host(&state.public_url);
    let control = format!("tls://{control_host}:54331");
    let readme = format!(
        "# sheed node enrollment: {name}\n\n\
node id: {node_id}\n\
fingerprint: {fingerprint}\n\
control: {control}\n\n\
Copy this directory to the node, then:\n\n\
  sudo install -d -m 700 /etc/sheed/node /etc/sheed/node/secrets\n\
  sudo install -m 600 {} /etc/sheed/node/secrets/node.token\n\
  sudo sheed-node -C /etc/sheed/node init --id {node_id} --name \"{name}\" \\\n\
    --control {control} --server-name {control_host} \\\n\
    --ca {} --cert {} --key {}\n\
  sudo sheed-node -C /etc/sheed/node run\n",
        token_file.display(),
        ca_file.display(),
        cert_path.display(),
        key_file.display(),
    );
    write_private_file(&readme_file, readme.as_bytes())?;
    state
        .store
        .upsert_node(node_id, &token, certificate.fingerprint, now)
        .await
        .map_err(store_error)?;
    if let Some(address) = &address {
        state
            .store
            .set_node_address(node_id, Some(address))
            .await
            .map_err(store_error)?;
    }
    let _ = state
        .store
        .set_node_location(node_id, Some(&name), None, None)
        .await;
    Ok(json!({
        "node_id": node_id.to_string(),
        "name": name,
        "address": address,
        "fingerprint": fingerprint,
        "bundle": bundle.display().to_string(),
        "control": control,
        "files": {
            "cert": cert_path.display().to_string(),
            "key": key_file.display().to_string(),
            "ca": ca_file.display().to_string(),
            "token": token_file.display().to_string(),
            "readme": readme_file.display().to_string(),
        },
    }))
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> Result<(), ActionError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            ActionError::unavailable(format!("creating {}: {error}", parent.display()))
        })?;
    }
    std::fs::write(path, bytes).map_err(|error| {
        ActionError::unavailable(format!("writing {}: {error}", path.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |error| ActionError::unavailable(format!("restricting {}: {error}", path.display())),
        )?;
    }
    Ok(())
}

fn panel_control_host(public_url: &str) -> String {
    let rest = public_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(public_url);
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(host) = authority.strip_prefix('[')
        && let Some(end) = host.find(']')
    {
        return format!("[{}]", &host[..end]);
    }
    authority.split(':').next().unwrap_or(authority).to_owned()
}

async fn set_node_address(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let address = input.get("address").and_then(Value::as_str);
    if !state
        .store
        .set_node_address(node_id, address)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found("node not found"));
    }
    Ok(json!({ "node_id": node_id, "address": address }))
}

async fn set_node_location(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let display_name = input.get("display_name").and_then(Value::as_str);
    let country = input.get("country").and_then(Value::as_str);
    let country_name = input.get("country_name").and_then(Value::as_str);
    if !state
        .store
        .set_node_location(node_id, display_name, country, country_name)
        .await
        .map_err(store_error)?
    {
        return Err(ActionError::not_found("node not found"));
    }
    Ok(json!({
        "node_id": node_id,
        "display_name": display_name,
        "country": country,
        "country_name": country_name,
    }))
}

async fn revoke_node(state: &ApiState, input: &Map<String, Value>) -> Result<Value, ActionError> {
    let node_id = get_id(input, "node_id")?;
    let revoked = input
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let previous_revoked = state
        .store
        .node_revoked(node_id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("node {node_id} does not exist")))?;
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
    Ok(json!({
        "node_id": node_id,
        "revoked": revoked,
        "previous_revoked": previous_revoked,
    }))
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

async fn change_password(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let current = get_str(input, "current_password")?;
    let new = get_str(input, "new_password")?;
    if new.len() < 8 || new.len() > 256 {
        return Err(ActionError::bad_request(
            "new password must be between 8 and 256 characters",
        ));
    }
    state
        .store
        .change_password(principal.user_id, current, new, now)
        .await
        .map_err(|error| match error {
            StoreError::Auth(message) => ActionError::bad_request(message),
            other => store_error(other),
        })?;
    Ok(json!({ "changed": true }))
}

async fn account_settings(state: &ApiState, principal: &Principal) -> Result<Value, ActionError> {
    let password_changed_at = state
        .store
        .password_changed_at(principal.user_id)
        .await
        .map_err(|error| match error {
            StoreError::Auth(message) => ActionError::bad_request(message),
            other => store_error(other),
        })?;
    let mfa_enabled = state
        .store
        .totp_state(principal.user_id)
        .await
        .map_err(store_error)?
        .is_some_and(|state| state.enabled);
    Ok(json!({
        "password_changed_at": password_changed_at,
        "mfa_enabled": mfa_enabled,
    }))
}

fn subscription_json(subscription: &Subscription, control_version: i64) -> Value {
    json!({
        "subscription_id": subscription.id(),
        "control_version": control_version,
        "balance_centi": subscription.balance_centi(),
        "active_quota_id": subscription.active().map(|quota| quota.id()),
        "remaining_bytes": subscription.estimated_remaining_bytes(),
        "quotas": subscription.quotas().len(),
        "last_event_at": subscription.last_event_at(),
    })
}

fn get_str<'a>(input: &'a Map<String, Value>, name: &str) -> Result<&'a str, ActionError> {
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| ActionError::bad_request(format!("`{name}` is required")))
}

fn get_optional_string(
    input: &Map<String, Value>,
    name: &str,
) -> Result<Option<String>, ActionError> {
    match input.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.chars().count() > 200 {
                Err(ActionError::bad_request(format!(
                    "`{name}` must be at most 200 characters"
                )))
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Some(_) => Err(ActionError::bad_request(format!(
            "`{name}` must be a string"
        ))),
    }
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

pub(crate) fn store_error(error: StoreError) -> ActionError {
    match error {
        StoreError::UnknownSubscription(id) => {
            ActionError::not_found(format!("user {id} does not exist"))
        }
        StoreError::Conflict(message) => ActionError::conflict(message),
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
            ActionError::conflict("voucher already belongs to another user")
        }
        BillingError::ClaimWindowTooLong => {
            ActionError::bad_request("voucher claim window is too long")
        }
        BillingError::AlreadyRedeemed => ActionError::conflict("voucher already redeemed"),
        other => ActionError::bad_request(format!("voucher rejected: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn openvpn_allocates_the_next_free_address() {
        let settings = json!({ "server": "10.8.0.0 255.255.255.0" });
        let used = vec![json!({ "ip": "10.8.0.2" }), json!({ "ip": "10.8.0.3" })];
        assert_eq!(
            openvpn_next_ip(&settings, &used),
            Some("10.8.0.4".to_owned())
        );
        assert_eq!(
            openvpn_next_ip(&json!({ "server": "10.9.0.0 255.255.0.0" }), &[]),
            None
        );
    }
}
