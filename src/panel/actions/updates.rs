//! Panel and node software update actions.

use super::*;
use crate::panel::updater::{self, NodeUpdateTask, PanelUpdateTask};
use crate::store::{NewUpdateJob, UpdateSettings};
use crate::update::{
    NODE_COMPONENT, PANEL_COMPONENT, PlatformAsset, ReleaseInfo, current_platform_asset,
};

pub(super) fn specs() -> Vec<ActionSpec> {
    vec![
        ActionSpec::new(
            "panel.update.check",
            "Check for panel update",
            "Fetch the latest official sheed release metadata from GitHub.",
            "overview",
            vec!["system.write".into()],
            vec![],
        )
        .safe()
        .result("Current version, cached latest release, mirror setting, and job status."),
        ActionSpec::new(
            "panel.update.set_mirror",
            "Set update mirror",
            "Configure an optional base URL or template for third-party release asset downloads. Leave empty to download from GitHub.",
            "overview",
            vec!["system.write".into()],
            vec![
                Field::new("mirror_url", "Mirror URL", FieldKind::String).description(
                    "Base replacing https://github.com/mehrnet/sheed/releases/download, or a template using {tag}, {version}, and {asset}. Empty clears it.",
                ),
            ],
        )
        .danger(DangerLevel::Warning)
        .result("Current version, cached latest release, mirror setting, and job status."),
        ActionSpec::new(
            "panel.update.start",
            "Update panel",
            "Download, verify, and stage the latest official panel binary, then restart the panel process.",
            "overview",
            vec!["system.write".into()],
            vec![],
        )
        .confirm(
            Confirm::new(
                "Update the panel?",
                "The selected release is downloaded, checksum-verified, and staged. The panel process restarts in place; active API requests are interrupted.",
            )
            .confirm_label("Update")
            .danger(DangerLevel::Warning),
        )
        .danger(DangerLevel::Warning)
        .result("Panel update job status."),
    ]
}

fn updater_unavailable(error: anyhow::Error) -> ActionError {
    ActionError::unavailable(format!("updater unavailable: {error:#}"))
}

async fn latest_status(state: &ApiState) -> Result<Value, ActionError> {
    let settings = state.store.update_settings().await.map_err(store_error)?;
    let job = state
        .store
        .latest_update_job("panel", None)
        .await
        .map_err(store_error)?;
    Ok(updater::panel_update_status(&settings, job.as_ref()))
}

async fn cached_release(
    state: &ApiState,
    now: u64,
) -> Result<(UpdateSettings, ReleaseInfo), ActionError> {
    let settings = state.store.update_settings().await.map_err(store_error)?;
    if let Some(latest) = settings.latest.clone() {
        return Ok((settings, latest));
    }
    let client = crate::update::build_http_client().map_err(updater_unavailable)?;
    let release = crate::update::fetch_release(&client, None)
        .await
        .map_err(|error| {
            ActionError::unavailable(format!("checking GitHub releases: {error:#}"))
        })?;
    let settings = state
        .store
        .cache_latest_release(&release, now)
        .await
        .map_err(store_error)?;
    Ok((settings, release))
}

pub(super) async fn check_panel_update(state: &ApiState, now: u64) -> Result<Value, ActionError> {
    let client = crate::update::build_http_client().map_err(updater_unavailable)?;
    let release = crate::update::fetch_release(&client, None)
        .await
        .map_err(|error| {
            ActionError::unavailable(format!("checking GitHub releases: {error:#}"))
        })?;
    let settings = state
        .store
        .cache_latest_release(&release, now)
        .await
        .map_err(store_error)?;
    let job = state
        .store
        .latest_update_job("panel", None)
        .await
        .map_err(store_error)?;
    Ok(updater::panel_update_status(&settings, job.as_ref()))
}

pub(super) async fn set_update_mirror(
    state: &ApiState,
    input: &Map<String, Value>,
    now: u64,
) -> Result<Value, ActionError> {
    let mirror = input.get("mirror_url").and_then(Value::as_str);
    let mirror = crate::update::validate_mirror_url(mirror).map_err(ActionError::bad_request)?;
    state
        .store
        .set_update_mirror(mirror.as_deref(), now)
        .await
        .map_err(store_error)?;
    latest_status(state).await
}

pub(super) async fn start_panel_update(
    state: &ApiState,
    principal: &Principal,
    request_id: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let (settings, release) = cached_release(state, now).await?;
    let platform = current_platform_asset(PANEL_COMPONENT).ok_or_else(|| {
        ActionError::bad_request("this panel platform is not supported by official releases")
    })?;
    if !crate::update::update_available(crate::update::VERSION, &release.version) {
        return Err(ActionError::bad_request("panel is already up to date"));
    }
    if crate::update::asset(&release, &platform.binary).is_none() {
        return Err(ActionError::bad_request(format!(
            "release {} does not contain {}",
            release.tag, platform.binary
        )));
    }
    let source_url = crate::update::resolve_asset_url(
        settings.mirror_url.as_deref(),
        &release.tag,
        &platform.binary,
    );
    let job = state
        .store
        .create_update_job(
            &NewUpdateJob {
                target: "panel".into(),
                node_id: None,
                from_version: Some(crate::update::VERSION.to_owned()),
                target_version: release.version.clone(),
                asset_name: platform.binary,
                source_url,
                requested_by: Some(principal.username.clone()),
                request_id: request_id.map(str::to_owned),
            },
            now,
        )
        .await
        .map_err(store_error)?;
    let client = crate::update::build_http_client().map_err(updater_unavailable)?;
    updater::spawn_panel_update(PanelUpdateTask {
        store: state.store.clone(),
        updates_dir: state.updates_dir.clone(),
        job_id: job.id,
        release: release.clone(),
        mirror_url: settings.mirror_url.clone(),
        client,
    });
    Ok(updater::panel_update_status(&settings, Some(&job)))
}

fn node_online(state: &ApiState, node_id: crate::id::Id) -> bool {
    state
        .live
        .snapshot()
        .nodes
        .iter()
        .any(|node| node.node_id == node_id && node.online)
}

fn node_platform_or_error(node: &crate::store::NodeSummary) -> Result<PlatformAsset, ActionError> {
    updater::node_platform(node).ok_or_else(|| {
        ActionError::bad_request(
            "node does not support dashboard updates; update it from the node CLI",
        )
    })
}

pub(super) async fn start_node_update(
    state: &ApiState,
    principal: &Principal,
    input: &Map<String, Value>,
    request_id: Option<&str>,
    now: u64,
) -> Result<Value, ActionError> {
    let node_id = input.get_id("node_id")?;
    let nodes = state.store.list_nodes().await.map_err(store_error)?;
    let node = nodes
        .into_iter()
        .find(|node| node.id == node_id)
        .ok_or_else(|| ActionError::not_found(format!("node {node_id} does not exist")))?;
    if node.revoked {
        return Err(ActionError::bad_request(format!(
            "node {node_id} is revoked"
        )));
    }
    let Some(server) = state.server.clone() else {
        return Err(ActionError::unavailable(
            "node control is disabled on this panel",
        ));
    };
    if !node_online(state, node_id) {
        return Err(ActionError::conflict(format!("node {node_id} is offline")));
    }
    let platform = node_platform_or_error(&node)?;
    let current_version = crate::update::parse_software_version(
        node.software_version.as_deref().unwrap_or_default(),
        NODE_COMPONENT,
    )
    .ok_or_else(|| {
        ActionError::bad_request(
            "node did not report a software version; reconnect it with a current build",
        )
    })?;
    let (settings, release) = cached_release(state, now).await?;
    if !crate::update::update_available(&current_version, &release.version) {
        return Err(ActionError::bad_request("node is already up to date"));
    }
    if crate::update::asset(&release, &platform.binary).is_none() {
        return Err(ActionError::bad_request(format!(
            "release {} does not contain {}",
            release.tag, platform.binary
        )));
    }
    let source_url = crate::update::resolve_asset_url(
        settings.mirror_url.as_deref(),
        &release.tag,
        &platform.binary,
    );
    let job = state
        .store
        .create_update_job(
            &NewUpdateJob {
                target: "node".into(),
                node_id: Some(node_id.to_string()),
                from_version: Some(current_version),
                target_version: release.version.clone(),
                asset_name: platform.binary.clone(),
                source_url,
                requested_by: Some(principal.username.clone()),
                request_id: request_id.map(str::to_owned),
            },
            now,
        )
        .await
        .map_err(store_error)?;
    let client = crate::update::build_http_client().map_err(updater_unavailable)?;
    updater::spawn_node_update(NodeUpdateTask {
        store: state.store.clone(),
        server,
        job_id: job.id,
        node_id,
        release,
        mirror_url: settings.mirror_url,
        platform,
        client,
    });
    Ok(json!({
        "node_id": node_id.to_string(),
        "job": updater::update_job_json(&job),
    }))
}
