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

pub(super) async fn subscription_token(
    State(state): State<ApiState>,
    Extension(meta): Extension<RequestMeta>,
    Path(token): Path<String>,
    Query(query): Query<SubscriptionQuery>,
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
    let Some(subscription_id) = snapshot
        .subscription_id_for_token(&token)
        .await
        .map_err(|error| subscription_internal("reading subscription", error))?
    else {
        return Err(ApiFailure::not_found("subscription unavailable"));
    };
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
    let subscription_url = crate::subscription_token::url(state.public_url.as_str(), &token);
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
        token,
        headers,
        now,
        subscription_url,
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
            net_remaining_bytes: (i128::from(remaining_bytes) - i128::from(overage_bytes))
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                as i64,
            used_bytes: total_bytes
                .saturating_sub(remaining_bytes)
                .saturating_add(overage_bytes),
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
