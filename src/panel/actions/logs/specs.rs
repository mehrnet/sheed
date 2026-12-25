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
                        ("voucher", "Vouchers"),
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
