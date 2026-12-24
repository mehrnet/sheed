//! Public subscription URL serving.

use super::*;

/// Public per-subscription endpoint.
///
/// The complete path token is the bearer secret. Unknown, rotated, and cleared
/// tokens all return the same 404 so the endpoint cannot enumerate subscriptions.
/// Custom slash-containing path aliases resolve unchanged because the token
/// is matched as the complete path suffix.
#[derive(Debug, Deserialize)]
pub(super) struct SubscriptionQuery {
    #[serde(default)]
    format: Option<String>,
    /// Optional inbound id for a single-endpoint profile.
    #[serde(default)]
    inbound: Option<String>,
    /// Optional node id for a single-endpoint profile.
    #[serde(default)]
    node: Option<String>,
    /// Optional proxy scheme (`socks` or `http`) for a mixed listener.
    #[serde(default)]
    scheme: Option<String>,
}

/// Group a subscription's reachable inbounds/nodes by their exit outbound and then
/// by endpoint. This is the end-user view: one file per endpoint, labeled by
/// the exit country/name. `inbound_ids`/`outbound_ids` scope the result to one
/// subscription so different subscriptions can expose different locations
/// and protocols.
fn build_profiles(
    inbounds: &[Value],
    outbounds: &[Value],
    access: &crate::store::SubscriptionEntitlement,
    base_path: &str,
) -> Vec<Value> {
    let mut profile_map: std::collections::BTreeMap<String, serde_json::Map<String, Value>> =
        std::collections::BTreeMap::new();
    for inbound in inbounds {
        let Some(inbound_id) = inbound.get("id").and_then(Value::as_str) else {
            continue;
        };
        if !access.allows_enabled_inbound(inbound_id) {
            continue;
        }
        if inbound.get("enabled").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        if inbound.get("user_ready").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let Some(protocol) = inbound.get("protocol").and_then(Value::as_str) else {
            continue;
        };
        let format = match protocol {
            "openvpn" => "openvpn",
            "wireguard" | "amneziawg" => "wireguard",
            "shadowsocks" | "hysteria2" | "trojan" | "socks" | "http" | "mixed" => "link",
            _ => continue,
        };
        let Some(route_outbound_id) = access.open_outbound(inbound_id) else {
            continue;
        };
        let Some(outbound) = outbounds
            .iter()
            .find(|outbound| outbound.get("id").and_then(Value::as_str) == Some(route_outbound_id))
        else {
            continue;
        };
        let direct = outbound.get("protocol").and_then(Value::as_str) == Some("direct");
        let nodes = inbound
            .get("nodes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for node in nodes {
            let Some(node_id) = node.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Some(address) = node.get("address").and_then(Value::as_str) else {
                continue;
            };
            // A direct outbound exits on the node itself, so its location is
            // the node's location. A shared direct outbound can therefore
            // expose Germany on one node and Finland on another.
            let (profile_key, display_name, country, country_name) = if direct {
                (
                    format!("{}:{}", route_outbound_id, node_id),
                    node.get("display_name")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| outbound.get("display_name").cloned())
                        .unwrap_or(Value::Null),
                    node.get("country")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| outbound.get("country").cloned())
                        .unwrap_or(Value::Null),
                    node.get("country_name")
                        .filter(|value| !value.is_null())
                        .cloned()
                        .or_else(|| outbound.get("country_name").cloned())
                        .unwrap_or(Value::Null),
                )
            } else {
                (
                    route_outbound_id.to_owned(),
                    outbound.get("display_name").cloned().unwrap_or(Value::Null),
                    outbound.get("country").cloned().unwrap_or(Value::Null),
                    outbound.get("country_name").cloned().unwrap_or(Value::Null),
                )
            };
            let entry = profile_map.entry(profile_key.clone()).or_insert_with(|| {
                let mut profile = serde_json::Map::new();
                profile.insert("id".into(), Value::String(profile_key.clone()));
                profile.insert(
                    "name".into(),
                    outbound.get("name").cloned().unwrap_or(Value::Null),
                );
                profile.insert("display_name".into(), display_name);
                profile.insert("country".into(), country);
                profile.insert("country_name".into(), country_name);
                profile.insert("endpoints".into(), serde_json::json!([]));
                profile
            });
            let Some(endpoints) = entry.get_mut("endpoints").and_then(Value::as_array_mut) else {
                continue;
            };
            let position = endpoints.iter().position(|endpoint| {
                endpoint.get("node_id").and_then(Value::as_str) == Some(node_id)
            });
            let endpoint = match position {
                Some(index) => &mut endpoints[index],
                None => {
                    endpoints.push(serde_json::json!({
                        "node_id": node_id,
                        "address": address,
                        "options": [],
                    }));
                    let Some(endpoint) = endpoints.last_mut() else {
                        continue;
                    };
                    endpoint
                }
            };
            let Some(options) = endpoint.get_mut("options").and_then(Value::as_array_mut) else {
                continue;
            };
            let variants: &[(&str, Option<&str>)] = match protocol {
                "mixed" => &[("socks", Some("socks")), ("http", Some("http"))],
                _ => &[(protocol, None)],
            };
            for (option_protocol, scheme) in variants {
                let mut url =
                    format!("{base_path}?format={format}&inbound={inbound_id}&node={node_id}");
                if let Some(scheme) = scheme {
                    url.push_str("&scheme=");
                    url.push_str(scheme);
                }
                if options.iter().any(|option| {
                    option.get("protocol").and_then(Value::as_str) == Some(*option_protocol)
                        && option.get("url").and_then(Value::as_str) == Some(url.as_str())
                }) {
                    continue;
                }
                options.push(serde_json::json!({
                    "protocol": option_protocol,
                    "url": url,
                    "websocket": inbound
                        .get("websocket")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                }));
            }
        }
    }
    profile_map
        .into_values()
        .filter(|profile| {
            profile
                .get("endpoints")
                .and_then(Value::as_array)
                .is_some_and(|endpoints| !endpoints.is_empty())
        })
        .map(Value::Object)
        .collect()
}

fn filter_access_inbounds(
    all: &[Value],
    access: &crate::store::SubscriptionEntitlement,
) -> Vec<Value> {
    all.iter()
        .filter(|inbound| {
            inbound
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| access.allows_enabled_inbound(id))
        })
        .cloned()
        .collect()
}

fn filter_access_outbounds(
    all: &[Value],
    access: &crate::store::SubscriptionEntitlement,
) -> Vec<Value> {
    all.iter()
        .filter(|outbound| {
            outbound
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| access.allows_outbound(id))
        })
        .cloned()
        .collect()
}

pub(super) async fn subscription_token(
    State(state): State<ApiState>,
    Path(token): Path<String>,
    Query(query): Query<SubscriptionQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let subscription_id = state
        .store
        .subscription_id_for_token(&token)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading subscription: {error}")))?
        .ok_or_else(|| ApiFailure::not_found("unknown subscription"))?;
    let persisted = state
        .store
        .load_subscription(subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading subscription: {error}")))?
        .ok_or_else(|| ApiFailure::not_found("unknown subscription"))?;
    let subscription_name = state
        .store
        .subscription_name(subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading subscription name: {error}")))?;
    let user_id = state
        .store
        .user_id_for_subscription(subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading user: {error}")))?
        .unwrap_or(subscription_id);
    let resolved = crate::panel::subscription_page::resolve(&state.store, user_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading subscription page: {error}")))?;
    let now = now_secs();
    enforce_subscription_devices(
        &state,
        subscription_id,
        &persisted.subscription,
        &resolved.settings,
        &headers,
        now,
    )
    .await?;
    let current_access = state
        .store
        .subscription_entitlement(subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading access: {error}")))?;
    let has_quotas = !persisted.subscription.quotas().is_empty();
    let serviceable = persisted.subscription.select(now).is_some()
        || (!has_quotas && current_access.access_group_id.is_some());
    let (nodes, all_inbounds, all_outbounds) =
        load_subscription_catalog(&state, &current_access).await?;
    let selected_access = current_access.clone();
    let effective_format = resolve_subscription_format(
        &state,
        &selected_access,
        &query,
        &resolved.settings,
        &headers,
        serviceable,
    )
    .await?;
    let force_html = effective_format.as_deref() == Some("html");
    let force_json = effective_format.as_deref() == Some("json");
    let subscription_url = crate::subscription_token::url(&state.public_url, &token);
    let subscription_headers = match effective_format.as_deref() {
        None | Some("json" | "html") => {
            crate::panel::subscription_headers::SubscriptionHeaders::default()
        }
        _ => crate::panel::subscription_headers::build(
            &state,
            subscription_id,
            &resolved.settings,
            now,
            &subscription_url,
        )
        .await
        .map_err(ApiFailure::internal)?,
    };
    let file_label = subscription_name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("subscription");
    if let Some(response) = render_subscription_format(SubscriptionRenderContext {
        state: &state,
        access: &selected_access,
        query: &query,
        token: &token,
        subscription_name: subscription_name.as_deref(),
        file_label,
        user_id,
        nodes: &nodes,
        subscription_headers: &subscription_headers,
        format: effective_format.as_deref(),
    })
    .await?
    {
        return Ok(response);
    }

    let inbounds = filter_access_inbounds(&all_inbounds, &current_access);
    let outbounds = filter_access_outbounds(&all_outbounds, &current_access);
    let overage = state
        .store
        .quota_overage(subscription_id)
        .await
        .map_err(|error| ApiFailure::internal(format!("reading quota overage: {error}")))?;
    let active_quota_id = persisted.subscription.active().map(|quota| quota.id());
    let quotas = persisted.subscription.quotas();
    let mut quota_views = Vec::with_capacity(quotas.len());
    let mut total_bytes = 0u64;
    let mut remaining_bytes = 0u64;
    let mut overage_bytes = 0u64;
    let mut expires_at: Option<u64> = None;
    for quota in quotas {
        let total = quota.terms().quota_bytes();
        let remaining = quota.remaining_bytes();
        let over = overage.get(&quota.id()).copied().unwrap_or(0);
        overage_bytes = overage_bytes.saturating_add(over);
        let net_remaining = i128::from(remaining) - i128::from(over);
        let queued = quota.queued();
        let expires = (!queued).then_some(quota.expires_at());
        let expired = expires.is_some_and(|expiry| expiry <= now);
        let active = Some(quota.id()) == active_quota_id;
        if !quota.burned() {
            total_bytes = total_bytes.saturating_add(total);
            if !expired {
                remaining_bytes = remaining_bytes.saturating_add(remaining);
            }
        }
        if let Some(expiry) = expires {
            expires_at = Some(expires_at.map_or(expiry, |current| current.max(expiry)));
        }
        quota_views.push(serde_json::json!({
            "quota_id": quota.id(),
            "total_bytes": total,
            "remaining_bytes": remaining,
            "overage_bytes": over,
            "net_remaining_bytes": net_remaining
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
            "used_bytes": total.saturating_sub(remaining).saturating_add(over),
            "expires_at": expires,
            "queued": queued,
            "burned": quota.burned(),
            "exhausted": quota.exhausted(),
            "expired": expired,
            "active": active,
            "burnable": quota.terms().burnable,
        }));
    }
    let base_path = crate::subscription_token::path(&token);
    let profiles = if serviceable {
        build_profiles(&inbounds, &outbounds, &current_access, &base_path)
    } else {
        Vec::new()
    };
    let active = serviceable;
    let page_template = resolved.template.as_ref().map(|template| {
        serde_json::json!({
            "id": template.template_id,
            "name": template.name,
        })
    });
    let view = serde_json::json!({
        "subscription_id": subscription_id,
        "user_id": user_id,
        "name": subscription_name,
        "access_group_id": current_access.access_group_id,
        "access_group_name": current_access.access_group_name,
        "subscription_url": base_path,
        "settings": resolved.settings,
        "page_template": page_template,
        "total_bytes": total_bytes,
        "remaining_bytes": remaining_bytes,
        "overage_bytes": overage_bytes,
        "net_remaining_bytes": (i128::from(remaining_bytes) - i128::from(overage_bytes))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64,
        "used_bytes": total_bytes
            .saturating_sub(remaining_bytes)
            .saturating_add(overage_bytes),
        "expires_at": expires_at,
        "active": active,
        "quotas": quota_views,
        "profiles": profiles,
    });
    if force_json || (effective_format.is_none() && !wants_html(&headers)) {
        return Ok(Json(view).into_response());
    }
    if force_html || (effective_format.is_none() && wants_html(&headers)) {
        if let Some(template) = resolved.template {
            match crate::panel::subscription_page::render_template(&template.content, &view) {
                Ok(html) => {
                    return Ok((
                        [
                            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                            (header::CACHE_CONTROL, "no-cache"),
                            (header::CONTENT_SECURITY_POLICY, CUSTOM_PAGE_CSP),
                        ],
                        html,
                    )
                        .into_response());
                }
                Err(error) => {
                    tracing::error!(
                        template_id = %template.template_id,
                        %error,
                        "subscription template failed; serving built-in page"
                    );
                }
            }
        }
        return Ok((
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            INDEX_HTML,
        )
            .into_response());
    }
    Ok(Json(view).into_response())
}

async fn enforce_subscription_devices(
    state: &ApiState,
    subscription_id: u64,
    subscription: &crate::billing::Subscription,
    page_settings: &Value,
    headers: &HeaderMap,
    now: u64,
) -> Result<(), ApiFailure> {
    let device_limit = subscription
        .active()
        .map(|quota| quota.terms().device_limit)
        .or_else(|| {
            subscription
                .quotas()
                .iter()
                .find(|quota| !quota.burned())
                .map(|quota| quota.terms().device_limit)
        })
        .unwrap_or(0);
    let telemetry = crate::panel::subscription_devices::ClientTelemetry::from_headers(headers);
    let Some(device) = telemetry.device_input() else {
        return Ok(());
    };
    let enforce = page_settings
        .get("enforce_device_limit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if enforce && device_limit > 0 {
        let count = state
            .store
            .count_recent_subscription_devices(
                subscription_id,
                now.saturating_sub(DEVICE_ACTIVE_WINDOW_SECS),
                Some(&device.hwid),
            )
            .await
            .map_err(|error| {
                ApiFailure::internal(format!("reading subscription devices: {error}"))
            })?;
        if count >= u64::from(device_limit) {
            return Err(ApiFailure::forbidden(
                "device limit reached for this subscription",
            ));
        }
    }
    if let Err(error) = state
        .store
        .upsert_subscription_device(subscription_id, device, now)
        .await
    {
        tracing::warn!(%error, "failed to record subscription device");
    }
    Ok(())
}

async fn load_subscription_catalog(
    state: &ApiState,
    access: &crate::store::SubscriptionAccess,
) -> Result<(Vec<crate::store::NodeSummary>, Vec<Value>, Vec<Value>), ApiFailure> {
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    let all_inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?
        .into_iter()
        .map(|inbound| {
            let endpoints = inbound
                .nodes
                .iter()
                .filter_map(|node_id| {
                    if !access.assigned_to_node(node_id) {
                        return None;
                    }
                    let node = nodes
                        .iter()
                        .find(|node| !node.revoked && node.id.to_string() == *node_id)?;
                    let address = node
                        .address
                        .clone()
                        .filter(|address| !address.trim().is_empty())?;
                    Some(serde_json::json!({
                        "id": node_id,
                        "address": address,
                        "display_name": node.display_name,
                        "country": node.country,
                        "country_name": node.country_name,
                    }))
                })
                .collect::<Vec<_>>();
            let user_ready = access.has_enabled_user(&inbound.id)
                || (inbound.protocol == "openvpn"
                    && crate::panel::openvpn::AuthMode::from_settings(&inbound.settings)
                        == crate::panel::openvpn::AuthMode::None);
            serde_json::json!({
                "id": inbound.id,
                "name": inbound.name,
                "protocol": inbound.protocol,
                "enabled": inbound.enabled,
                "user_ready": user_ready,
                "websocket": crate::control::ws_transport(&inbound.settings).is_some(),
                "nodes": endpoints,
            })
        })
        .collect::<Vec<_>>();
    let all_outbounds = state
        .store
        .list_outbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading outbounds: {error}")))?
        .into_iter()
        .map(|outbound| {
            serde_json::json!({
                "id": outbound.id,
                "name": outbound.name,
                "protocol": outbound.protocol,
                "display_name": outbound.settings.get("display_name"),
                "country": outbound.settings.get("country"),
                "country_name": outbound.settings.get("country_name"),
            })
        })
        .collect::<Vec<_>>();
    Ok((nodes, all_inbounds, all_outbounds))
}

async fn resolve_subscription_format(
    state: &ApiState,
    access: &crate::store::SubscriptionAccess,
    query: &SubscriptionQuery,
    page_settings: &Value,
    headers: &HeaderMap,
    serviceable: bool,
) -> Result<Option<String>, ApiFailure> {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let mut effective_format = query
        .format
        .as_deref()
        .map(crate::panel::subscription_page::canonical_format);
    if effective_format.is_none() {
        effective_format =
            crate::panel::subscription_page::user_agent_format(page_settings, user_agent);
    }
    let accepts_html = wants_html(headers);
    let needs_xray = if serviceable
        && (effective_format.as_deref() == Some("hybrid")
            || (effective_format.is_none() && !accepts_html))
    {
        Some(
            crate::panel::xray::xray_required(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await
            .map_err(ApiFailure::internal)?,
        )
    } else {
        None
    };
    if effective_format.as_deref() == Some("hybrid") && needs_xray == Some(false) {
        effective_format = Some("base64".to_owned());
    }
    if effective_format.is_none() && !accepts_html {
        effective_format = Some(if needs_xray == Some(true) {
            "xray".to_owned()
        } else {
            "base64".to_owned()
        });
    }
    if !serviceable && !matches!(effective_format.as_deref(), None | Some("json" | "html")) {
        return Err(ApiFailure::not_found(
            "this subscription is not active or has no remaining quota",
        ));
    }
    Ok(effective_format)
}

#[derive(Clone, Copy)]
struct SubscriptionRenderContext<'a> {
    state: &'a ApiState,
    access: &'a crate::store::SubscriptionAccess,
    query: &'a SubscriptionQuery,
    token: &'a str,
    subscription_name: Option<&'a str>,
    file_label: &'a str,
    user_id: u64,
    nodes: &'a [crate::store::NodeSummary],
    subscription_headers: &'a crate::panel::subscription_headers::SubscriptionHeaders,
    format: Option<&'a str>,
}

async fn render_subscription_format(
    ctx: SubscriptionRenderContext<'_>,
) -> Result<Option<Response>, ApiFailure> {
    let SubscriptionRenderContext {
        state,
        access,
        query,
        token,
        subscription_name,
        file_label,
        user_id,
        nodes,
        subscription_headers,
        format: format_name,
    } = ctx;
    match format_name {
        Some("wireguard") => {
            let config = wireguard_config(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            let filename = crate::panel::subscription_files::subscription_filename(
                subscription_name,
                user_id,
                file_label,
                token,
                "wireguard",
                query.node.as_deref(),
                nodes,
                "conf",
            );
            Ok(Some(apply_subscription_headers(
                (
                    [
                        (
                            header::CONTENT_TYPE,
                            "application/x-wireguard-profile".to_owned(),
                        ),
                        (
                            header::CONTENT_DISPOSITION,
                            format!("attachment; filename=\"{filename}\""),
                        ),
                    ],
                    config,
                )
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("link") => {
            let links = subscription_links(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            let link = match query.scheme.as_deref() {
                Some("socks") => links.into_iter().find(|link| link.starts_with("socks5://")),
                Some("http") => links.into_iter().find(|link| link.starts_with("http://")),
                _ => links.into_iter().next(),
            };
            let Some(link) = link else {
                return Err(ApiFailure::not_found("no share link for this inbound"));
            };
            Ok(Some(apply_subscription_headers(
                (
                    [
                        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    link,
                )
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("base64") => {
            let links = subscription_links(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            if links.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no shareable inbound",
                ));
            }
            Ok(Some(apply_subscription_headers(
                (
                    [
                        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    {
                        let mut entries = subscription_headers.comments.clone();
                        entries.extend(links.iter().cloned());
                        crate::panel::links::encode_subscription(&entries)
                    },
                )
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("openvpn") => {
            let profile = openvpn_profile(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            let filename = crate::panel::subscription_files::subscription_filename(
                subscription_name,
                user_id,
                file_label,
                token,
                "openvpn",
                query.node.as_deref(),
                nodes,
                "ovpn",
            );
            Ok(Some(apply_subscription_headers(
                (
                    [
                        (
                            header::CONTENT_TYPE,
                            "application/x-openvpn-profile".to_owned(),
                        ),
                        (
                            header::CONTENT_DISPOSITION,
                            format!("attachment; filename=\"{filename}\""),
                        ),
                    ],
                    profile,
                )
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("xray") => {
            let configs = crate::panel::xray::subscription_xray_configs(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await
            .map_err(ApiFailure::internal)?;
            if configs.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no Xray-compatible inbound",
                ));
            }
            Ok(Some(apply_subscription_headers(
                ([(header::CACHE_CONTROL, "no-store")], Json(configs)).into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("hybrid") => {
            let configs = crate::panel::xray::subscription_xray_configs(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await
            .map_err(ApiFailure::internal)?;
            let links = subscription_links(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?
            .into_iter()
            .filter(|link| link.starts_with("awg://") || link.starts_with("ovpn://"))
            .collect::<Vec<_>>();
            if configs.is_empty() && links.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no Xray, AmneziaWG, or OpenVPN config",
                ));
            }
            Ok(Some(apply_subscription_headers(
                (
                    [(header::CACHE_CONTROL, "no-store")],
                    Json(serde_json::json!({
                        "xray": configs,
                        "links": links,
                    })),
                )
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("custom-outbound") => {
            let outbound = subscription_custom_outbound(
                state,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .await?;
            Ok(Some(apply_subscription_headers(
                ([(header::CACHE_CONTROL, "no-store")], Json(outbound)).into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("auto") => {
            if let Ok(config) = wireguard_config(state, access, None, None).await {
                return Ok(Some(apply_subscription_headers(
                    (
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        config,
                    )
                        .into_response(),
                    &subscription_headers.headers,
                )));
            }
            if let Ok(profile) = openvpn_profile(state, access, None, None).await {
                return Ok(Some(apply_subscription_headers(
                    (
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        profile,
                    )
                        .into_response(),
                    &subscription_headers.headers,
                )));
            }
            Err(ApiFailure::not_found(
                "this subscription has no renderable inbound",
            ))
        }
        _ => Ok(None),
    }
}

fn apply_subscription_headers(
    mut response: Response,
    headers: &[(HeaderName, HeaderValue)],
) -> Response {
    for (name, value) in headers {
        response.headers_mut().insert(name.clone(), value.clone());
    }
    response
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().to_ascii_lowercase().starts_with("text/html"))
        })
}

/// Render one WireGuard/AmneziaWG profile for a subscription, inbound, and node.
///
/// Each public node gets its own config: WireGuard identifies peers by public
/// key, and a node without an address is private (control/testing only) and is
/// never rendered to subscribers.
async fn wireguard_config(
    state: &ApiState,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<String, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    for inbound in inbounds.iter().filter(|inbound| {
        matches!(inbound.protocol.as_str(), "wireguard" | "amneziawg")
            && access.allows_enabled_inbound(&inbound.id)
    }) {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let Some(outbound) = access.render_outbound(&inbound.id) else {
            continue;
        };
        let interface = inbound.settings.get("interface");
        let Some(server_private) = interface
            .and_then(|interface| interface.get("private_key"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Some(server_public) = crate::panel::provision::wireguard_public_key(server_private)
        else {
            continue;
        };
        let Some(port) = interface
            .and_then(|interface| interface.get("listen_port"))
            .and_then(Value::as_u64)
        else {
            continue;
        };
        let Some(user) = inbound
            .users
            .iter()
            .find(|user| user.subscription_id == access.subscription_id && user.enabled)
        else {
            continue;
        };
        let Some(client_private) = user.credentials.get("private_key").and_then(Value::as_str)
        else {
            continue;
        };
        let Some(allowed) = user.credentials.get("allowed_ips").and_then(Value::as_str) else {
            continue;
        };
        let Some((node_id, address)) = inbound.nodes.iter().find_map(|node_id| {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                return None;
            }
            if !access.assigned_to_node(node_id) {
                return None;
            }
            nodes
                .iter()
                .find(|node| !node.revoked && node.id.to_string() == *node_id)
                .and_then(|node| {
                    node.address
                        .clone()
                        .filter(|address| !address.trim().is_empty())
                        .map(|address| (node.id, address))
                })
        }) else {
            continue;
        };
        let groups = state
            .store
            .listener_groups_for_node(node_id)
            .await
            .map_err(|error| ApiFailure::internal(format!("reading listener groups: {error}")))?;
        let group = groups.iter().find(|group| {
            group.inbound_id == inbound.id && Some(group.outbound_id.as_str()) == outbound
        });
        let port = group.map(|group| u64::from(group.port)).unwrap_or(port);
        let client_address = match group
            .and_then(|group| (!group.address.trim().is_empty()).then_some(group.address.as_str()))
        {
            Some(group_address) => crate::panel::links::remap_allowed_ips(
                allowed,
                interface
                    .and_then(|interface| interface.get("address"))
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                group_address,
            ),
            None => allowed.to_owned(),
        };
        let endpoint = format!("{address}:{port}");
        // AmneziaWG clients need the same obfuscation parameters as the server.
        let mut extra = String::new();
        if inbound.protocol == "amneziawg"
            && let Some(interface) = interface.and_then(Value::as_object)
        {
            for (key, label) in [
                ("jc", "Jc"),
                ("jmin", "Jmin"),
                ("jmax", "Jmax"),
                ("s1", "S1"),
                ("s2", "S2"),
                ("h1", "H1"),
                ("h2", "H2"),
                ("h3", "H3"),
                ("h4", "H4"),
            ] {
                if let Some(value) = interface.get(key) {
                    match value {
                        Value::Number(number) => extra.push_str(&format!("{label} = {number}\n")),
                        Value::String(text) => extra.push_str(&format!("{label} = {text}\n")),
                        _ => {}
                    }
                }
            }
        }
        // Mobile networks commonly need a smaller MTU than the 1420 default.
        let mtu = interface
            .and_then(|interface| interface.get("mtu"))
            .and_then(Value::as_u64)
            .unwrap_or(1280);
        return Ok(format!(
            "[Interface]\nPrivateKey = {client_private}\nAddress = {client_address}\nMTU = {mtu}\nDNS = 1.1.1.1\n{extra}\n[Peer]\nPublicKey = {server_public}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        ));
    }
    Err(ApiFailure::not_found(
        "no public WireGuard node serves this subscription",
    ))
}

/// Render an Xray custom outbound for clients that cannot import a plugin
/// query from a standard `ss://` link (notably v2rayNG).
async fn subscription_custom_outbound(
    state: &ApiState,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<Value, ApiFailure> {
    let inbounds = state
        .store
        .list_inbounds()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading inbounds: {error}")))?;
    let nodes = state
        .store
        .list_nodes()
        .await
        .map_err(|error| ApiFailure::internal(format!("reading nodes: {error}")))?;
    for inbound in inbounds
        .iter()
        .filter(|inbound| access.allows_enabled_inbound(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        if access.render_outbound(&inbound.id).is_none() {
            continue;
        }
        for node_id in &inbound.nodes {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                continue;
            }
            if !access.assigned_to_node(node_id) {
                continue;
            }
            let Some(node) = nodes
                .iter()
                .find(|node| !node.revoked && node.id.to_string() == *node_id)
            else {
                continue;
            };
            let remark = match node.display_name.as_deref().map(str::trim) {
                Some(name) if !name.is_empty() => format!("{} · {name}", inbound.name),
                _ => inbound.name.clone(),
            };
            if let Some(outbound) = crate::panel::links::shadowsocks_v2rayng_outbound(
                inbound,
                access.subscription_id,
                &remark,
            ) {
                return Ok(outbound);
            }
        }
    }
    Err(ApiFailure::not_found(
        "this subscription has no v2rayNG-compatible Shadowsocks WebSocket inbound",
    ))
}
