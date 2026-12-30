//! Frozen Marzban API v0.8.4 compatibility facade.
//!
//! The facade exposes a bounded subset of the Marzban v0.8.4 HTTP API and
//! maps each Marzban username to one fixed-billing sheed subscription. See
//! `docs/marzban-compat.md` and `docs/marzban-compat-contract.json` for the
//! frozen contract.

mod admin;
mod meta;
mod model;
mod users;

pub(super) use admin::{admin_token, get_current_admin};
pub(super) use meta::{core_stats, inbounds, system_stats};
pub(super) use users::{
    activate_next_plan, create_user, delete_expired_users, delete_user, get_expired_users,
    get_user, get_user_usage, get_users, get_users_usage, modify_user, reset_all_users_usage,
    reset_user_usage, revoke_user_subscription, set_user_owner,
};

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::api::Principal;
use crate::store::{PasarguardUserRecord, StoreError};

use super::{ApiState, RequestMeta};

#[derive(Debug)]
pub(super) struct MarzbanError {
    status: StatusCode,
    detail: String,
}

impl MarzbanError {
    pub(super) fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
        }
    }

    pub(super) fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, detail)
    }

    pub(super) fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, detail)
    }

    pub(super) fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, detail)
    }

    pub(super) fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, detail)
    }

    pub(super) fn conflict(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, detail)
    }

    pub(super) fn unprocessable(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, detail)
    }

    pub(super) fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
    }
}

impl IntoResponse for MarzbanError {
    fn into_response(self) -> Response {
        (self.status, axum::Json(json!({ "detail": self.detail }))).into_response()
    }
}

pub(super) fn store_error(error: StoreError) -> MarzbanError {
    use crate::billing::BillingError;
    match error {
        StoreError::Conflict(message) => MarzbanError::conflict(message),
        StoreError::UnknownSubscription(_) => MarzbanError::not_found("User not found"),
        StoreError::Billing(BillingError::FixedBillingNoStacking) => {
            MarzbanError::conflict("fixed billing cannot stack quotas; update quota #0 instead")
        }
        StoreError::Billing(BillingError::FixedQuotaInvariant) => {
            MarzbanError::conflict("fixed billing requires quota #0 only")
        }
        StoreError::Billing(BillingError::FixedQuotaBurned) => {
            MarzbanError::conflict("fixed quota #0 is burned")
        }
        StoreError::Billing(BillingError::ClockWentBackwards) => {
            MarzbanError::conflict("clock moved backwards")
        }
        StoreError::Billing(error) => MarzbanError::bad_request(error.to_string()),
        other => {
            tracing::error!(%other, "marzban compatibility store error");
            MarzbanError::internal()
        }
    }
}

pub(super) async fn authenticate_marzban(
    state: &ApiState,
    headers: &HeaderMap,
    meta: &RequestMeta,
) -> Result<Principal, MarzbanError> {
    super::authenticate(state, headers, meta)
        .await
        .map_err(|_| MarzbanError::unauthorized("Could not validate credentials"))
}

pub(super) fn is_sudo(principal: &Principal) -> bool {
    principal.role == "owner" || principal.permissions.iter().any(|value| value == "*")
}

pub(super) fn require_permission(
    principal: &Principal,
    permission: &str,
) -> Result<(), MarzbanError> {
    if principal.can(permission) {
        Ok(())
    } else {
        Err(MarzbanError::forbidden("You're not allowed"))
    }
}

pub(super) fn require_sudo(principal: &Principal) -> Result<(), MarzbanError> {
    if is_sudo(principal) {
        Ok(())
    } else {
        Err(MarzbanError::forbidden("You're not allowed"))
    }
}

pub(super) fn can_read_all(principal: &Principal) -> bool {
    is_sudo(principal) || principal.can_all("subscriptions.read")
}

pub(super) fn can_write_all(principal: &Principal) -> bool {
    is_sudo(principal) || principal.can_all("subscriptions.write")
}

pub(super) fn can_read_record(principal: &Principal, record: &PasarguardUserRecord) -> bool {
    can_read_all(principal) || record.managed_by == Some(principal.user_id)
}

pub(super) fn can_write_record(principal: &Principal, record: &PasarguardUserRecord) -> bool {
    can_write_all(principal) || record.managed_by == Some(principal.user_id)
}

pub(super) fn json_object(body: &Bytes) -> Result<Map<String, Value>, MarzbanError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| MarzbanError::unprocessable(format!("invalid JSON body: {error}")))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| MarzbanError::unprocessable("request body must be a JSON object"))
}

fn percent_decode(input: &str) -> Result<String, MarzbanError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(MarzbanError::unprocessable("invalid percent escape"));
                }
                let high = (bytes[index + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| MarzbanError::unprocessable("invalid percent escape"))?;
                let low = (bytes[index + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| MarzbanError::unprocessable("invalid percent escape"))?;
                out.push(((high << 4) | low) as u8);
                index += 3;
            }
            value => {
                out.push(value);
                index += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| MarzbanError::unprocessable("request body is not valid UTF-8"))
}

pub(super) fn parse_form(body: &Bytes) -> Result<BTreeMap<String, String>, MarzbanError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| MarzbanError::unprocessable("form body is not valid UTF-8"))?;
    let mut fields = BTreeMap::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        fields.insert(percent_decode(key)?, percent_decode(value)?);
    }
    Ok(fields)
}

pub(super) fn parse_query(raw: Option<&str>) -> Result<Vec<(String, String)>, MarzbanError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::new();
    for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.push((percent_decode(key)?, percent_decode(value)?));
    }
    Ok(pairs)
}

pub(super) fn query_first<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

pub(super) fn query_all<'a>(query: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    query
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

fn selected_tags(inbounds: Option<&Value>) -> Vec<String> {
    let mut tags = Vec::new();
    let Some(object) = inbounds.and_then(Value::as_object) else {
        return tags;
    };
    for list in object.values() {
        let Some(list) = list.as_array() else {
            continue;
        };
        for tag in list {
            if let Some(tag) = tag.as_str().filter(|tag| !tag.is_empty())
                && !tags.iter().any(|existing| existing == tag)
            {
                tags.push(tag.to_owned());
            }
        }
    }
    tags
}

pub(super) async fn resolve_access_group(
    state: &ApiState,
    inbounds: Option<&Value>,
) -> Result<Option<String>, MarzbanError> {
    let tags = selected_tags(inbounds);
    if tags.is_empty() {
        return Ok(None);
    }
    let groups = state
        .store
        .list_access_groups()
        .await
        .map_err(store_error)?;
    let mut resolved = std::collections::BTreeSet::new();
    for tag in tags {
        let exact = groups
            .iter()
            .filter(|group| group.access_group_id == tag)
            .collect::<Vec<_>>();
        let matches = if exact.is_empty() {
            groups
                .iter()
                .filter(|group| group.name == tag)
                .collect::<Vec<_>>()
        } else {
            exact
        };
        let Some(group) = matches.first() else {
            return Err(MarzbanError::unprocessable(format!(
                "Inbound {tag} doesn't exist"
            )));
        };
        if matches.len() > 1 {
            return Err(MarzbanError::conflict(format!(
                "Inbound tag {tag} is ambiguous"
            )));
        }
        if !group.enabled {
            return Err(MarzbanError::unprocessable(format!(
                "Inbound {tag} is disabled"
            )));
        }
        resolved.insert(group.access_group_id.clone());
    }
    if resolved.len() > 1 {
        return Err(MarzbanError::conflict(
            "selected inbounds must belong to one access group",
        ));
    }
    Ok(resolved.into_iter().next())
}

pub(super) async fn assign_access_group(
    state: &ApiState,
    subscription_id: u64,
    access_group_id: &str,
    now: u64,
) -> Result<(), MarzbanError> {
    let generator = |subscription_id: u64,
                     protocol: &str,
                     settings: &Value,
                     used: &[Value],
                     existing_private: Option<&str>| {
        crate::panel::actions::generate_group_credentials(
            state,
            subscription_id,
            protocol,
            settings,
            used,
            existing_private,
        )
    };
    state
        .store
        .set_subscription_access_group_with_generator(
            subscription_id,
            access_group_id,
            None,
            now,
            Some(&generator),
        )
        .await
        .map_err(store_error)?;
    Ok(())
}

pub(super) fn now() -> u64 {
    super::now_secs()
}
