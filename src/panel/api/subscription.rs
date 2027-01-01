//! Public subscription URL serving.

use super::*;
use crate::panel::subscription_links::SubscriptionCatalog;
use crate::subscription_render::{PageTemplateRef, SubscriptionLivePage, SubscriptionPageContext};

fn subscription_internal(context: &'static str, error: impl std::fmt::Display) -> ApiFailure {
    tracing::error!(%error, context, "subscription request failed");
    ApiFailure::internal("subscription service unavailable")
}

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
                let mut params: Vec<(&str, &str)> = vec![
                    ("format", format),
                    ("inbound", inbound_id),
                    ("node", node_id),
                ];
                if let Some(scheme) = scheme {
                    params.push(("scheme", scheme));
                }
                let url = crate::url_util::with_query(base_path, &params);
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

fn pasarguard_subscription_suffix(raw: &str) -> Option<(String, String)> {
    const SUFFIXES: &[&str] = &[
        "links",
        "links_base64",
        "xray",
        "wireguard",
        "openvpn",
        "link",
        "info",
        "raw",
        "apps",
        "usage",
        "clash",
        "clash_meta",
        "sing_box",
        "outline",
        "block",
    ];
    let (base, suffix) = raw.rsplit_once('/')?;
    if base.is_empty() {
        return None;
    }
    let suffix = suffix.to_ascii_lowercase();
    SUFFIXES
        .contains(&suffix.as_str())
        .then(|| (base.to_owned(), suffix))
}

pub(super) async fn subscription_token(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    Path(token): Path<String>,
    Query(mut query): Query<SubscriptionQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let limit_keys = vec![format!(
        "public-subscription:{}",
        meta.actor_ip.as_deref().unwrap_or("unknown")
    )];
    if let Some(retry_after) = state
        .public_subscription_limiter
        .lock()
        .map_err(|_| subscription_internal("subscription limiter lock", "unavailable"))?
        .try_acquire(&limit_keys)
    {
        let _ = retry_after;
        return Err(ApiFailure::too_many_requests(
            "too many subscription requests",
        ));
    }
    crate::subscription_token::validate(&token)
        .map_err(|_| ApiFailure::not_found("subscription unavailable"))?;
    let pasarguard_candidate = pasarguard_subscription_suffix(&token);
    if let Some((base, _)) = &pasarguard_candidate {
        crate::subscription_token::validate(base)
            .map_err(|_| ApiFailure::not_found("subscription unavailable"))?;
    }
    if [
        query.format.as_deref(),
        query.inbound.as_deref(),
        query.node.as_deref(),
        query.scheme.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| {
        value.is_empty()
            || value.len() > 256
            || value
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
    }) {
        return Err(ApiFailure::bad_request(
            "invalid subscription query parameter",
        ));
    }
    let permit = state
        .subscription_render_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiFailure::too_many_requests("too many concurrent subscription renders"))?;
    let now = now_secs();
    let mut snapshot = state
        .store
        .read_snapshot()
        .await
        .map_err(|error| subscription_internal("reading subscription snapshot", error))?;
    let mut effective_token = token;
    let mut subscription_id = snapshot
        .subscription_id_for_token(&effective_token)
        .await
        .map_err(|error| subscription_internal("reading subscription", error))?;
    let mut matched_suffix = None;
    if subscription_id.is_none()
        && let Some((base, suffix)) = pasarguard_candidate
        && let Some(id) = snapshot
            .subscription_id_for_token(&base)
            .await
            .map_err(|error| subscription_internal("reading subscription", error))?
    {
        subscription_id = Some(id);
        effective_token = base;
        matched_suffix = Some(suffix);
    }
    let Some(subscription_id) = subscription_id else {
        return Err(ApiFailure::not_found("subscription unavailable"));
    };
    if let Some(suffix) = matched_suffix {
        match suffix.as_str() {
            "links" => query.format = Some("__pg_links".into()),
            "links_base64" => query.format = Some("base64".into()),
            "xray" => query.format = Some("xray".into()),
            "wireguard" => query.format = Some("wireguard".into()),
            "openvpn" => query.format = Some("openvpn".into()),
            "link" => query.format = Some("link".into()),
            _ => {
                return Err(ApiFailure::not_found(
                    "subscription client format not supported",
                ));
            }
        }
    }
    let Some(persisted) = snapshot
        .load_subscription(subscription_id)
        .await
        .map_err(|error| subscription_internal("reading subscription", error))?
    else {
        return Err(ApiFailure::not_found("subscription unavailable"));
    };
    let subscription_name = snapshot
        .subscription_name(subscription_id)
        .await
        .map_err(|error| subscription_internal("reading subscription name", error))?;
    let user_id = snapshot
        .user_id_for_subscription(subscription_id)
        .await
        .map_err(|error| subscription_internal("reading subscription user", error))?
        .unwrap_or(subscription_id);
    let resolved = crate::panel::subscription_page::resolve_from(&mut snapshot, user_id)
        .await
        .map_err(|error| subscription_internal("reading subscription page", error))?;
    let mut entitlements = snapshot
        .subscription_entitlements()
        .await
        .map_err(|error| subscription_internal("reading subscription access", error))?;
    let current_access = entitlements
        .remove(&subscription_id)
        .ok_or_else(|| ApiFailure::internal("subscription entitlement missing"))?;
    let overage = snapshot
        .quota_overage(subscription_id)
        .await
        .map_err(|error| subscription_internal("reading quota overage", error))?;
    let observed = snapshot
        .subscription_observations(
            subscription_id,
            crate::panel::observations::retention_cutoff(now),
            crate::panel::observations::MAX_USAGE_WINDOWS,
            crate::panel::observations::MAX_IP_WINDOWS,
        )
        .await
        .map_err(|error| subscription_internal("reading subscription observations", error))?;
    let observations = crate::panel::observations::summary_json(&observed, now, false);
    let catalog = crate::panel::subscription_links::load_catalog_from(&mut snapshot).await?;
    snapshot
        .finish()
        .await
        .map_err(|error| subscription_internal("finishing subscription snapshot", error))?;
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let hwid = headers
        .get("x-hwid")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if let Err(error) = state
        .store
        .record_subscription_update(
            subscription_id,
            &user_agent,
            meta.actor_ip.as_deref(),
            hwid.as_deref(),
            now,
        )
        .await
    {
        tracing::warn!(%error, subscription_id, "recording subscription update failed");
    }
    let subscription_url = state.subscription_url(&effective_token);
    let subscription_path = state.subscription_path(&effective_token);
    let render_input = SubscriptionRenderInput {
        persisted,
        subscription_name,
        user_id,
        resolved,
        current_access,
        overage,
        observations,
        catalog,
        query,
        token: effective_token,
        headers,
        now,
        subscription_url,
        subscription_path,
    };
    let timeout_duration = state.subscription_render_timeout;
    let rendered = tokio::time::timeout(
        timeout_duration,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            render_subscription_response(render_input)
        }),
    )
    .await;
    match rendered {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => Err(subscription_internal("subscription render task", error)),
        Err(_) => Err(subscription_internal(
            "subscription render timed out",
            "render timeout",
        )),
    }
}

struct SubscriptionRenderInput {
    persisted: crate::store::PersistedSubscription,
    subscription_name: Option<String>,
    user_id: u64,
    resolved: crate::panel::subscription_page::ResolvedSubscriptionPage,
    current_access: crate::store::SubscriptionEntitlement,
    overage: std::collections::BTreeMap<u64, u64>,
    observations: Value,
    catalog: SubscriptionCatalog,
    query: SubscriptionQuery,
    token: String,
    headers: HeaderMap,
    now: u64,
    subscription_url: String,
    subscription_path: String,
}

fn render_subscription_response(input: SubscriptionRenderInput) -> Result<Response, ApiFailure> {
    let SubscriptionRenderInput {
        persisted,
        subscription_name,
        user_id,
        resolved,
        current_access,
        overage,
        observations,
        catalog,
        query,
        token,
        headers,
        now,
        subscription_url,
        subscription_path,
    } = input;
    let subscription_id = persisted.id;
    let has_quotas = !persisted.subscription.quotas().is_empty();
    let serviceable = persisted.subscription.select(now).is_some()
        || (!has_quotas && current_access.access_group_id.is_some());
    let (all_inbounds, all_outbounds) = load_subscription_catalog(&catalog, &current_access);
    let selected_access = current_access.clone();
    let effective_format = resolve_subscription_format(
        &catalog,
        &selected_access,
        &query,
        &resolved.settings,
        &headers,
        serviceable,
    )?;
    let force_html = effective_format.as_deref() == Some("html");
    let force_json = effective_format.as_deref() == Some("json");
    let subscription_headers = match effective_format.as_deref() {
        None | Some("json" | "html") => {
            crate::panel::subscription_headers::SubscriptionHeaders::default()
        }
        _ => crate::panel::subscription_headers::build_from_snapshot(
            Some(&persisted),
            &overage,
            &resolved.settings,
            now,
            &subscription_url,
        ),
    };
    let file_label = subscription_name
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("subscription");
    if let Some(response) = render_subscription_format(SubscriptionRenderContext {
        catalog: &catalog,
        access: &selected_access,
        query: &query,
        token: &token,
        subscription_name: subscription_name.as_deref(),
        file_label,
        user_id,
        nodes: &catalog.nodes,
        subscription_headers: &subscription_headers,
        format: effective_format.as_deref(),
    })? {
        return Ok(response);
    }

    let inbounds = filter_access_inbounds(&all_inbounds, &current_access);
    let outbounds = filter_access_outbounds(&all_outbounds, &current_access);
    let active_quota_id = persisted.subscription.active().map(|quota| quota.id());
    let quotas = persisted.subscription.quotas();
    let mut quota_views = Vec::with_capacity(quotas.len());
    let mut total_bytes: Option<u64> = Some(0);
    let mut remaining_bytes: Option<u64> = Some(0);
    let mut used_bytes = 0u64;
    let mut overage_bytes = 0u64;
    let mut expires_at: Option<u64> = None;
    for quota in quotas {
        let total = quota.terms().bytes;
        let remaining = quota.remaining_bytes();
        let over = overage.get(&quota.id()).copied().unwrap_or(0);
        overage_bytes = overage_bytes.saturating_add(over);
        let net_remaining = remaining.map(|remaining| {
            let net = i128::from(remaining) - i128::from(over);
            net.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        });
        let expires = quota.expires_at();
        let expired = expires.is_some_and(|expiry| expiry <= now);
        let active = Some(quota.id()) == active_quota_id;
        if !quota.burned() {
            total_bytes = match (total_bytes, total) {
                (Some(accumulated), Some(limit)) => Some(accumulated.saturating_add(limit)),
                _ => None,
            };
            used_bytes = used_bytes.saturating_add(quota.used_bytes());
            if !expired {
                remaining_bytes = match (remaining_bytes, remaining) {
                    (Some(accumulated), Some(value)) => Some(accumulated.saturating_add(value)),
                    _ => None,
                };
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
            "net_remaining_bytes": net_remaining,
            "used_bytes": quota.used_bytes().saturating_add(over),
            "expires_at": expires,
            "burned": quota.burned(),
            "exhausted": quota.exhausted(),
            "expired": expired,
            "active": active,
            "burnable": quota.terms().burnable,
        }));
    }
    let net_remaining_bytes = remaining_bytes.map(|remaining| {
        (i128::from(remaining) - i128::from(overage_bytes))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    });
    let base_path = subscription_path;
    let profiles = if serviceable {
        build_profiles(&inbounds, &outbounds, &current_access, &base_path)
    } else {
        Vec::new()
    };
    let active = serviceable;
    let page_template = resolved.template.as_ref().map(|template| PageTemplateRef {
        id: Some(template.template_id.clone()),
        name: Some(template.name.clone()),
    });
    let view = SubscriptionPageContext {
        subscription_id,
        user_id,
        name: subscription_name.clone(),
        access_group_id: current_access.access_group_id.clone(),
        access_group_name: current_access.access_group_name.clone(),
        access_group_description: current_access.access_group_description.clone(),
        subscription_url: base_path,
        settings: resolved.settings.clone(),
        page_template,
        live: Some(SubscriptionLivePage {
            total_bytes,
            remaining_bytes,
            overage_bytes,
            net_remaining_bytes,
            used_bytes: used_bytes.saturating_add(overage_bytes),
            expires_at,
            active,
            quotas: quota_views,
            profiles,
            observations,
        }),
        replica: false,
        projection_version: 0,
        voucher_state: false,
    }
    .to_value();
    if force_json || (effective_format.is_none() && !wants_html(&headers)) {
        return Ok(apply_subscription_headers(
            Json(view).into_response(),
            &subscription_headers.headers,
        ));
    }
    if force_html || (effective_format.is_none() && wants_html(&headers)) {
        if let Some(template) = resolved.template {
            match crate::panel::subscription_page::render_template(&template.content, &view) {
                Ok(html) => {
                    return Ok(apply_subscription_headers(
                        (
                            [
                                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                                (header::CONTENT_SECURITY_POLICY, CUSTOM_PAGE_CSP),
                            ],
                            html,
                        )
                            .into_response(),
                        &subscription_headers.headers,
                    ));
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
        return Ok(apply_subscription_headers(
            (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                INDEX_HTML,
            )
                .into_response(),
            &subscription_headers.headers,
        ));
    }
    Ok(apply_subscription_headers(
        Json(view).into_response(),
        &subscription_headers.headers,
    ))
}
fn load_subscription_catalog(
    catalog: &SubscriptionCatalog,
    access: &crate::store::SubscriptionAccess,
) -> (Vec<Value>, Vec<Value>) {
    let all_inbounds = catalog
        .inbounds
        .iter()
        .map(|inbound| {
            let route = access.open_outbound(&inbound.id);
            let endpoints = inbound
                .nodes
                .iter()
                .filter_map(|node_id| {
                    if !access.assigned_to_node(node_id) {
                        return None;
                    }
                    let node = catalog.renderable_node(inbound, route?, node_id)?;
                    let address = node
                        .address
                        .clone()
                        .filter(|address| !address.trim().is_empty())?;
                    Some(serde_json::json!({
                        "id": node_id.clone(),
                        "address": address,
                        "display_name": node.display_name.clone(),
                        "country": node.country.clone(),
                        "country_name": node.country_name.clone(),
                    }))
                })
                .collect::<Vec<_>>();
            let user_ready = access.has_enabled_user(&inbound.id)
                || (inbound.protocol == "openvpn"
                    && crate::panel::openvpn::AuthMode::from_settings(&inbound.settings)
                        == crate::panel::openvpn::AuthMode::None);
            serde_json::json!({
                "id": inbound.id.clone(),
                "name": inbound.name.clone(),
                "protocol": inbound.protocol.clone(),
                "enabled": inbound.enabled,
                "user_ready": user_ready,
                "websocket": crate::control::ws_transport(&inbound.settings).is_some(),
                "nodes": endpoints,
            })
        })
        .collect::<Vec<_>>();
    let all_outbounds = catalog
        .outbounds
        .iter()
        .map(|outbound| {
            serde_json::json!({
                "id": outbound.id.clone(),
                "name": outbound.name.clone(),
                "protocol": outbound.protocol.clone(),
                "display_name": outbound.settings.get("display_name"),
                "country": outbound.settings.get("country"),
                "country_name": outbound.settings.get("country_name"),
            })
        })
        .collect::<Vec<_>>();
    (all_inbounds, all_outbounds)
}

fn resolve_subscription_format(
    catalog: &SubscriptionCatalog,
    access: &crate::store::SubscriptionAccess,
    query: &SubscriptionQuery,
    page_settings: &Value,
    headers: &HeaderMap,
    serviceable: bool,
) -> Result<Option<String>, ApiFailure> {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let explicit_format = query.format.is_some();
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
        && !accepts_html
        && (matches!(effective_format.as_deref(), Some("hybrid" | "xray"))
            || effective_format.is_none())
    {
        Some(crate::panel::xray::xray_required(
            catalog,
            access,
            query.inbound.as_deref(),
            query.node.as_deref(),
        ))
    } else {
        None
    };
    if effective_format.as_deref() == Some("hybrid") && needs_xray == Some(false) {
        effective_format = Some("base64".to_owned());
    }
    if !explicit_format && effective_format.as_deref() == Some("xray") && needs_xray == Some(false)
    {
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
    catalog: &'a SubscriptionCatalog,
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

fn render_subscription_format(
    ctx: SubscriptionRenderContext<'_>,
) -> Result<Option<Response>, ApiFailure> {
    let SubscriptionRenderContext {
        catalog,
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
        Some("__pg_links") => {
            let links = subscription_links(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?;
            if links.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no shareable inbound",
                ));
            }
            Ok(Some(apply_subscription_headers(
                (
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    links.join("\n"),
                )
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("wireguard") => {
            let config = wireguard_config(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?;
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
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?;
            let link = match query.scheme.as_deref() {
                Some("socks") => links.into_iter().find(|link| link.starts_with("socks5://")),
                Some("http") => links.into_iter().find(|link| link.starts_with("http://")),
                _ => links.into_iter().next(),
            };
            let Some(link) = link else {
                return Err(ApiFailure::not_found("no share link for this inbound"));
            };
            Ok(Some(apply_subscription_headers(
                ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], link).into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("base64") => {
            let links = subscription_links(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?;
            if links.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no shareable inbound",
                ));
            }
            Ok(Some(apply_subscription_headers(
                ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], {
                    let mut entries = subscription_headers.comments.clone();
                    entries.extend(links.iter().cloned());
                    crate::panel::links::encode_subscription(&entries)
                })
                    .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("openvpn") => {
            let profile = openvpn_profile(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?;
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
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .map_err(ApiFailure::internal)?;
            if configs.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no Xray-compatible inbound",
                ));
            }
            Ok(Some(apply_subscription_headers(
                Json(configs).into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("hybrid") => {
            let configs = crate::panel::xray::subscription_xray_configs(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )
            .map_err(ApiFailure::internal)?;
            let links = subscription_links(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?
            .into_iter()
            .filter(|link| link.starts_with("awg://") || link.starts_with("ovpn://"))
            .collect::<Vec<_>>();
            if configs.is_empty() && links.is_empty() {
                return Err(ApiFailure::not_found(
                    "this subscription has no Xray, AmneziaWG, or OpenVPN config",
                ));
            }
            Ok(Some(apply_subscription_headers(
                Json(serde_json::json!({
                    "xray": configs,
                    "links": links,
                }))
                .into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("custom-outbound") => {
            let outbound = subscription_custom_outbound(
                catalog,
                access,
                query.inbound.as_deref(),
                query.node.as_deref(),
            )?;
            Ok(Some(apply_subscription_headers(
                Json(outbound).into_response(),
                &subscription_headers.headers,
            )))
        }
        Some("auto") => {
            if let Ok(config) = wireguard_config(catalog, access, None, None) {
                return Ok(Some(apply_subscription_headers(
                    (
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        config,
                    )
                        .into_response(),
                    &subscription_headers.headers,
                )));
            }
            if let Ok(profile) = openvpn_profile(catalog, access, None, None) {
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
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Accept, User-Agent"));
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
fn wireguard_config(
    catalog: &SubscriptionCatalog,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<String, ApiFailure> {
    let safe_line = |value: &str| !value.chars().any(char::is_control);
    for inbound in catalog.inbounds.iter().filter(|inbound| {
        matches!(inbound.protocol.as_str(), "wireguard" | "amneziawg")
            && access.allows_enabled_inbound(&inbound.id)
    }) {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let Some(outbound) = access.open_outbound(&inbound.id) else {
            continue;
        };
        let interface = inbound.settings.get("interface");
        let Some(interface_object) = interface.and_then(Value::as_object) else {
            continue;
        };
        if crate::panel::actions::validate::validate_amneziawg_fields(
            interface_object,
            "WireGuard interface",
        )
        .is_err()
        {
            continue;
        }
        let Some(server_private) = interface
            .and_then(|interface| interface.get("private_key"))
            .and_then(Value::as_str)
            .filter(|value| safe_line(value))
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
        let Some(client_private) = user
            .credentials
            .get("private_key")
            .and_then(Value::as_str)
            .filter(|value| safe_line(value))
        else {
            continue;
        };
        let Some(allowed) = user
            .credentials
            .get("allowed_ips")
            .and_then(Value::as_str)
            .filter(|value| safe_line(value))
        else {
            continue;
        };
        let Some(node) = catalog.first_renderable_node(inbound, outbound, access, node_filter)
        else {
            continue;
        };
        let node_id = node.id;
        let Some(address) =
            crate::url_util::format_host(node.address.as_deref().unwrap_or_default()).ok()
        else {
            continue;
        };
        let group = catalog
            .groups_for_node(&node_id.to_string())
            .iter()
            .find(|group| group.inbound_id == inbound.id && group.outbound_id == outbound);
        let port = group.map(|group| u64::from(group.port)).unwrap_or(port);
        let client_address = match group
            .and_then(|group| (!group.address.trim().is_empty()).then_some(group.address.as_str()))
        {
            Some(group_address) => {
                if !safe_line(group_address) {
                    continue;
                }
                let Some(interface_address) = interface
                    .and_then(|interface| interface.get("address"))
                    .and_then(Value::as_str)
                    .filter(|value| safe_line(value))
                else {
                    continue;
                };
                crate::panel::links::remap_allowed_ips(allowed, interface_address, group_address)
            }
            None => allowed.to_owned(),
        };
        let endpoint = format!("{address}:{port}");
        let preshared_key = user
            .credentials
            .get("preshared_key")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty() && safe_line(value));
        let keepalive = user
            .credentials
            .get("persistent_keepalive")
            .and_then(Value::as_u64)
            .filter(|value| *value > 0)
            .unwrap_or(25);
        // AmneziaWG clients need the same obfuscation parameters as the server.
        let mut extra = String::new();
        if inbound.protocol == "amneziawg" {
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
                if let Some(value) = interface_object
                    .get(key)
                    .or_else(|| interface_object.get(label))
                {
                    match value {
                        Value::Number(number) => extra.push_str(&format!("{label} = {number}\n")),
                        Value::String(text)
                            if safe_line(text) && !text.chars().any(char::is_whitespace) =>
                        {
                            extra.push_str(&format!("{label} = {text}\n"))
                        }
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
        let mut profile = format!(
            "[Interface]\nPrivateKey = {client_private}\nAddress = {client_address}\nMTU = {mtu}\nDNS = 1.1.1.1\n{extra}\n[Peer]\nPublicKey = {server_public}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = {keepalive}\n"
        );
        if let Some(preshared_key) = preshared_key {
            profile.push_str(&format!("PresharedKey = {preshared_key}\n"));
        }
        return Ok(profile);
    }
    Err(ApiFailure::not_found(
        "no public WireGuard node serves this subscription",
    ))
}

/// Render an Xray custom outbound for clients that cannot import a plugin
/// query from a standard `ss://` link (notably v2rayNG).
fn subscription_custom_outbound(
    catalog: &SubscriptionCatalog,
    access: &crate::store::SubscriptionAccess,
    inbound_filter: Option<&str>,
    node_filter: Option<&str>,
) -> Result<Value, ApiFailure> {
    for inbound in catalog
        .inbounds
        .iter()
        .filter(|inbound| access.allows_enabled_inbound(&inbound.id))
    {
        if inbound_filter.is_some_and(|filter| filter != inbound.id.as_str()) {
            continue;
        }
        let Some(route) = access.open_outbound(&inbound.id) else {
            continue;
        };
        for node_id in &inbound.nodes {
            if node_filter.is_some_and(|filter| filter != node_id.as_str()) {
                continue;
            }
            if !access.assigned_to_node(node_id) {
                continue;
            }
            let Some(node) = catalog.renderable_node(inbound, route, node_id) else {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        InboundRecord, ListenerGroupRecord, NodeSummary, OutboundRecord, SubscriptionEntitlement,
        SubscriptionRoute,
    };
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};

    fn renderable_catalog(
        capabilities: Value,
        inbound: &InboundRecord,
        outbound_protocol: &str,
        groups: Vec<ListenerGroupRecord>,
    ) -> (SubscriptionCatalog, SubscriptionEntitlement) {
        let node_id = crate::id::Id::from_parts(1, 0);
        let catalog = SubscriptionCatalog {
            inbounds: vec![inbound.clone()],
            nodes: vec![NodeSummary {
                id: node_id,
                revoked: false,
                created_at: 0,
                last_seen_at: None,
                cert_fingerprint: "00".repeat(32),
                address: Some("vpn.example.test".into()),
                display_name: Some("Frankfurt".into()),
                country: Some("DE".into()),
                country_name: Some("Germany".into()),
                capabilities: Some(capabilities),
                software_version: None,
                software_version_at: None,
            }],
            outbounds: vec![OutboundRecord {
                id: "egress".into(),
                name: "Egress".into(),
                protocol: outbound_protocol.into(),
                settings: json!({}),
                enabled: true,
                generation: 1,
                nodes: vec![node_id.to_string()],
                created_at: 0,
                updated_at: 0,
            }],
            listener_groups: BTreeMap::from([(node_id.to_string(), groups)]),
        };
        let access = SubscriptionEntitlement {
            subscription_id: 7,
            fwmark: 1000,
            access_group_id: Some("group".into()),
            access_group_name: Some("Group".into()),
            access_group_description: String::new(),
            access_enabled: true,
            inbound_ids: vec![inbound.id.clone()],
            outbound_ids: vec!["egress".into()],
            routes: vec![SubscriptionRoute {
                inbound_id: None,
                outbound_id: "egress".into(),
                fwmark: 1000,
            }],
            enabled_inbound_ids: vec![inbound.id.clone()],
            users_by_inbound: BTreeMap::new(),
            open_routes: BTreeMap::from([(inbound.id.clone(), "egress".into())]),
            assigned_node_ids: BTreeSet::from([node_id.to_string()]),
        };
        (catalog, access)
    }

    #[test]
    fn metadata_endpoints_follow_render_eligibility() {
        let node_id = crate::id::Id::from_parts(1, 0);
        let inbound = InboundRecord {
            id: "wg".into(),
            name: "WG".into(),
            protocol: "wireguard".into(),
            settings: json!({}),
            enabled: true,
            generation: 1,
            nodes: vec![node_id.to_string()],
            users: Vec::new(),
            created_at: 0,
            updated_at: 0,
        };
        let capabilities = json!({
            "cores": [
                { "core": "wireguard", "available": true },
                { "core": "openvpn", "available": false }
            ]
        });

        // Outbound protocol is unavailable on the node: metadata must not
        // advertise an endpoint the renderers would reject/omit.
        let (catalog, access) =
            renderable_catalog(capabilities.clone(), &inbound, "openvpn", Vec::new());
        let (inbounds, _) = load_subscription_catalog(&catalog, &access);
        assert!(
            inbounds[0]["nodes"].as_array().unwrap().is_empty(),
            "{inbounds:?}"
        );

        // Direct outbound is supported, but active grouping for this inbound
        // without a matching route group must also hide the endpoint.
        let mismatched_group = ListenerGroupRecord {
            node_id: node_id.to_string(),
            inbound_id: inbound.id.clone(),
            outbound_id: "other".into(),
            port: 51999,
            address: String::new(),
        };
        let (catalog, access) = renderable_catalog(
            capabilities.clone(),
            &inbound,
            "direct",
            vec![mismatched_group],
        );
        let (inbounds, _) = load_subscription_catalog(&catalog, &access);
        assert!(
            inbounds[0]["nodes"].as_array().unwrap().is_empty(),
            "{inbounds:?}"
        );

        let matching_group = ListenerGroupRecord {
            node_id: node_id.to_string(),
            inbound_id: inbound.id.clone(),
            outbound_id: "egress".into(),
            port: 51999,
            address: String::new(),
        };
        let (catalog, access) =
            renderable_catalog(capabilities, &inbound, "direct", vec![matching_group]);
        let (inbounds, _) = load_subscription_catalog(&catalog, &access);
        assert_eq!(
            inbounds[0]["nodes"].as_array().unwrap().len(),
            1,
            "{inbounds:?}"
        );
    }

    #[test]
    fn wireguard_config_picks_a_renderable_node_not_just_the_first_inbound_node() {
        let first_id = crate::id::Id::from_parts(1, 0);
        let second_id = crate::id::Id::from_parts(2, 0);
        let inbound = InboundRecord {
            id: "wg".into(),
            name: "WG".into(),
            protocol: "wireguard".into(),
            settings: json!({
                "interface": {
                    "private_key": "LHDhK3oGRvkiefQnx7OOczTY5Tic/xZ6HcMOc/gmtoM=",
                    "address": "10.66.0.1/24",
                    "listen_port": 51820
                }
            }),
            enabled: true,
            generation: 1,
            nodes: vec![first_id.to_string(), second_id.to_string()],
            users: vec![crate::store::InboundUserRecord {
                subscription_id: 7,
                credentials: json!({
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": "10.66.0.2/32"
                }),
                enabled: true,
            }],
            created_at: 0,
            updated_at: 0,
        };
        let first = NodeSummary {
            id: first_id,
            revoked: false,
            created_at: 0,
            last_seen_at: None,
            cert_fingerprint: "00".repeat(32),
            address: Some("first.example.test".into()),
            display_name: None,
            country: None,
            country_name: None,
            capabilities: Some(json!({"cores": [{"core": "wireguard", "available": true}]})),
            software_version: None,
            software_version_at: None,
        };
        let second = NodeSummary {
            id: second_id,
            address: Some("second.example.test".into()),
            capabilities: Some(
                json!({"cores": [{"core": "wireguard", "available": true}, {"core": "openvpn", "available": true}]}),
            ),
            ..first.clone()
        };
        let catalog = SubscriptionCatalog {
            inbounds: vec![inbound.clone()],
            nodes: vec![first, second],
            outbounds: vec![OutboundRecord {
                id: "egress".into(),
                name: "Egress".into(),
                protocol: "openvpn".into(),
                settings: json!({}),
                enabled: true,
                generation: 1,
                nodes: vec![first_id.to_string(), second_id.to_string()],
                created_at: 0,
                updated_at: 0,
            }],
            listener_groups: BTreeMap::new(),
        };
        let access = SubscriptionEntitlement {
            subscription_id: 7,
            fwmark: 1000,
            access_group_id: Some("group".into()),
            access_group_name: Some("Group".into()),
            access_group_description: String::new(),
            access_enabled: true,
            inbound_ids: vec![inbound.id.clone()],
            outbound_ids: vec!["egress".into()],
            routes: vec![SubscriptionRoute {
                inbound_id: None,
                outbound_id: "egress".into(),
                fwmark: 1000,
            }],
            enabled_inbound_ids: vec![inbound.id.clone()],
            users_by_inbound: BTreeMap::new(),
            open_routes: BTreeMap::from([(inbound.id.clone(), "egress".into())]),
            assigned_node_ids: [first_id.to_string(), second_id.to_string()]
                .into_iter()
                .collect(),
        };
        let profile = wireguard_config(&catalog, &access, None, None).unwrap();
        assert!(
            profile.contains("Endpoint = second.example.test:51820"),
            "{profile}"
        );
    }
}
