//! Overview action specs and handlers.

use super::*;

pub(super) fn overview_specs() -> Vec<ActionSpec> {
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
pub(super) fn human_bytes(value: u64) -> String {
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
pub(super) fn human_age(now: u64, timestamp: u64) -> String {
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
pub(super) fn short_machine_id(value: &str) -> String {
    if value.len() > 12 {
        format!("{}…{}", &value[..8], &value[value.len() - 3..])
    } else {
        value.to_owned()
    }
}
pub(super) async fn routing_graph(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let mut snapshot = state.store.read_snapshot().await.map_err(store_error)?;
    let subscriptions = snapshot
        .list_subscription_summaries(200)
        .await
        .map_err(store_error)?;
    let nodes = snapshot.list_nodes().await.map_err(store_error)?;
    let mut assignments = std::collections::BTreeMap::new();
    for subscription in &subscriptions {
        assignments.insert(
            subscription.id,
            snapshot
                .nodes_for(subscription.id)
                .await
                .map_err(store_error)?,
        );
    }
    snapshot.finish().await.map_err(store_error)?;
    let mut graph_nodes = Vec::new();
    let mut graph_edges = Vec::new();
    let mut assignment_count = 0usize;
    let mut unassigned = 0usize;
    let mut node_counts: std::collections::BTreeMap<crate::id::Id, usize> =
        std::collections::BTreeMap::new();

    for subscription in &subscriptions {
        let assigned = assignments.remove(&subscription.id).unwrap_or_default();
        if assigned.is_empty() {
            unassigned += 1;
        }
        let has_remaining = subscription
            .remaining_bytes
            .is_none_or(|remaining| remaining > 0);
        let status = if assigned.is_empty() {
            "warning"
        } else if subscription.active_quota_id.is_some() && has_remaining {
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
                {
                    "label": "Remaining",
                    "value": subscription
                        .remaining_bytes
                        .map(human_bytes)
                        .unwrap_or_else(|| "Unlimited".to_owned()),
                },
                {"label": "Access group", "value": subscription.access_group_id.clone().unwrap_or_else(|| "none".into())},
                {"label": "Quotas", "value": subscription.quotas.to_string()},
            ],
            "details": {
                "subscription_id": subscription.id,
                "control_version": subscription.control_version,
                "remaining_bytes": subscription.remaining_bytes,
                "access_group_id": subscription.access_group_id,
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
pub(super) async fn server_status(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let lifecycle = *state.lifecycle.borrow();
    let db_ok = state.store.ping().await.is_ok();
    let subscriptions = state
        .store
        .count_subscriptions()
        .await
        .map_err(store_error)?;
    let nodes = state.store.count_nodes().await.map_err(store_error)?;
    let jobs = state.store.job_counts().await.map_err(store_error)?;
    let update_settings = state.store.update_settings().await.map_err(store_error)?;
    let update_job = state
        .store
        .latest_update_job("panel", None)
        .await
        .map_err(store_error)?;
    Ok(json!({
        "ready": lifecycle == crate::panel::server::LifecycleState::Serving && db_ok,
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
        "version": crate::update::VERSION,
        "update": crate::panel::updater::panel_update_status(&update_settings, update_job.as_ref()),
    }))
}
