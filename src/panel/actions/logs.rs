//! Logs action specs and handlers.

use super::*;

pub(super) fn logs_specs_1() -> Vec<ActionSpec> {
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
pub(super) fn logs_specs_2() -> Vec<ActionSpec> {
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
pub(super) async fn list_jobs(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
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
pub(super) async fn list_journal(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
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
pub(super) fn filter_str<'a>(input: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    input
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && *value != "all")
}
pub(super) fn csv_list(input: &Map<String, Value>, name: &str) -> Vec<String> {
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
pub(super) fn journal_filter(input: &Map<String, Value>, default_limit: usize) -> JournalFilter {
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
pub(super) async fn export_journal(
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
pub(super) fn csv_row(entry: &JournalEntry) -> String {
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
pub(super) async fn archive_journal(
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
pub(super) async fn verify_journal(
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
pub(super) async fn create_checkpoint(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let checkpoint = crate::panel::checkpoints::create(&state.store, now)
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
pub(super) async fn list_checkpoints(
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
pub(super) async fn prune_journal(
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
pub(super) async fn backup_database(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let label = input
        .get("label")
        .and_then(Value::as_str)
        .map(|value| value.trim().chars().take(64).collect::<String>())
        .filter(|value| !value.is_empty());
    let directory = crate::panel::backup::backup_directory();
    let report = crate::panel::backup::run(&state.store, &directory, label, now)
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
pub(super) async fn list_alerts(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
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
pub(super) async fn acknowledge_alert(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let rule = input.get_str("rule")?;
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
pub(super) async fn list_notifications(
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
pub(super) async fn read_notification(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("notification_id")?;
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
pub(super) async fn acknowledge_notification(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let id = input.get_u64("notification_id")?;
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
pub(super) async fn read_all_notifications(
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
pub(super) async fn list_notification_hooks(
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
pub(super) async fn create_notification_hook(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let scope = input.get_str("scope")?;
    if !matches!(scope, "panel" | "subscription" | "all") {
        return Err(ActionError::bad_request(
            "`scope` must be `panel`, `subscription`, or `all`",
        ));
    }
    let url = input.get_str("url")?;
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
pub(super) async fn delete_notification_hook(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("hook_id")?;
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
pub(super) async fn send_notification(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let scope = input.get_str("scope")?;
    if !matches!(scope, "panel" | "subscription") {
        return Err(ActionError::bad_request(
            "`scope` must be `panel` or `subscription`",
        ));
    }
    let subscription_id = if scope == "subscription" {
        let subscription_id = input.get_u64("subscription_id")?;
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
        Some(subscription_id)
    } else {
        None
    };
    let notification = NotificationInput {
        scope: scope.to_owned(),
        kind: filter_str(input, "kind").unwrap_or("custom").to_owned(),
        severity: filter_str(input, "severity").unwrap_or("info").to_owned(),
        title: input.get_str("title")?.to_owned(),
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
        crate::panel::notifications::create_panel(&state.store, &state.events, notification).await
    } else {
        crate::panel::notifications::create_subscription(&state.store, &state.events, notification)
            .await
    }
    .map_err(store_error)?;
    Ok(json!({
        "notification_id": created.id,
        "scope": created.scope,
        "kind": created.kind,
        "created_at": created.created_at,
    }))
}
pub(super) async fn get_journal_entry(
    state: &ApiState,
    input: &Map<String, Value>,
) -> Result<Value, ActionError> {
    let id = input.get_u64("id")?;
    let entry = state
        .store
        .journal_entry(id)
        .await
        .map_err(store_error)?
        .ok_or_else(|| ActionError::not_found(format!("journal entry {id} does not exist")))?;
    Ok(json!({ "entry": journal_entry_json(&entry) }))
}
pub(super) fn notification_json(notification: &crate::store::Notification) -> Value {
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
pub(super) fn journal_entry_json(entry: &JournalEntry) -> Value {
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
pub(super) async fn get_job(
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
pub(super) async fn replay_job(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let job_id = input.get_u64("job_id")?;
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
pub(super) fn job_json(job: &Job) -> Value {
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
pub(super) fn job_log_json(log: &JobLog) -> Value {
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
