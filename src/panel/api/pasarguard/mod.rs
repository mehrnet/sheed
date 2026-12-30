//! Frozen PasarGuard v5.6.0 compatibility facade.
//!
//! The facade exposes a bounded subset of the PasarGuard v5.6.0 HTTP API used
//! by seller bots and maps each PasarGuard username to one fixed-billing sheed
//! subscription. See `docs/pasarguard-compat.md` and
//! `docs/pasarguard-compat-contract.json` for the frozen contract.

mod admin;
mod meta;
mod model;
mod users;

pub(super) use admin::{
    admin_token, get_current_admin, get_role, list_admins, list_admins_simple, list_roles,
    list_roles_simple,
};
pub(super) use meta::{
    group, groups, groups_simple, inbound_details, inbounds, system_resources, system_stats,
    system_users,
};
pub(super) use users::{
    activate_next_plan, bulk_delete, bulk_disable, bulk_enable, bulk_reset, bulk_revoke_subs,
    bulk_set_owner, create_user, delete_expired_users, delete_user, get_expired_users, get_user,
    get_user_hwids, get_user_sub_update, get_user_subscription, get_user_usage, get_users,
    get_users_simple, get_users_usage, modify_user, reset_all_users_usage, reset_user_hwids,
    reset_user_usage, revoke_user_subscription, set_user_disabled, set_user_owner,
};

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use crate::api::Principal;
use crate::store::{PasarguardGroupRecord, PasarguardUserRecord, StoreError};

use super::{ApiState, RequestMeta};

#[derive(Debug)]
pub(super) struct PasarguardError {
    status: StatusCode,
    detail: String,
}

impl PasarguardError {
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

impl IntoResponse for PasarguardError {
    fn into_response(self) -> Response {
        (self.status, axum::Json(json!({ "detail": self.detail }))).into_response()
    }
}

pub(super) fn store_error(error: StoreError) -> PasarguardError {
    use crate::billing::BillingError;
    match error {
        StoreError::Conflict(message) => PasarguardError::conflict(message),
        StoreError::UnknownSubscription(_) => PasarguardError::not_found("User not found"),
        StoreError::Billing(BillingError::FixedBillingNoStacking) => {
            PasarguardError::conflict("fixed billing cannot stack quotas; update quota #0 instead")
        }
        StoreError::Billing(BillingError::FixedQuotaInvariant) => {
            PasarguardError::conflict("fixed billing requires quota #0 only")
        }
        StoreError::Billing(BillingError::FixedQuotaBurned) => {
            PasarguardError::conflict("fixed quota #0 is burned")
        }
        StoreError::Billing(BillingError::ClockWentBackwards) => {
            PasarguardError::conflict("clock moved backwards")
        }
        StoreError::Billing(error) => PasarguardError::bad_request(error.to_string()),
        other => {
            tracing::error!(%other, "pasarguard compatibility store error");
            PasarguardError::internal()
        }
    }
}

pub(super) async fn authenticate_pasarguard(
    state: &ApiState,
    headers: &HeaderMap,
    _meta: &RequestMeta,
) -> Result<Principal, PasarguardError> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let api_key = headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .and_then(|value| {
                    let (scheme, key) = value.split_once(' ')?;
                    scheme
                        .eq_ignore_ascii_case("apikey")
                        .then_some(key.trim())
                        .filter(|key| !key.is_empty())
                })
        });
    for candidate in authorization.into_iter().chain(api_key) {
        if let Ok(Some(principal)) = state.store.authenticate_api_token(candidate).await {
            return Ok(super::to_principal(principal));
        }
    }
    Err(PasarguardError::unauthorized(
        "Could not validate credentials",
    ))
}

pub(super) fn is_owner(principal: &Principal) -> bool {
    principal.role == "owner" || principal.permissions.iter().any(|value| value == "*")
}

pub(super) fn require_permission(
    principal: &Principal,
    permission: &str,
) -> Result<(), PasarguardError> {
    if principal.can(permission) {
        Ok(())
    } else {
        Err(PasarguardError::forbidden("You're not allowed"))
    }
}

pub(super) fn can_read_all(principal: &Principal) -> bool {
    is_owner(principal) || principal.can_all("subscriptions.read")
}

pub(super) fn can_write_all(principal: &Principal) -> bool {
    is_owner(principal) || principal.can_all("subscriptions.write")
}

pub(super) fn can_read_record(principal: &Principal, record: &PasarguardUserRecord) -> bool {
    can_read_all(principal) || record.managed_by == Some(principal.user_id)
}

pub(super) fn can_write_record(principal: &Principal, record: &PasarguardUserRecord) -> bool {
    can_write_all(principal) || record.managed_by == Some(principal.user_id)
}

pub(super) fn json_object(body: &Bytes) -> Result<Map<String, Value>, PasarguardError> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|error| PasarguardError::unprocessable(format!("invalid JSON body: {error}")))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| PasarguardError::unprocessable("request body must be a JSON object"))
}

fn percent_decode(input: &str) -> Result<String, PasarguardError> {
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
                    return Err(PasarguardError::unprocessable("invalid percent escape"));
                }
                let high = (bytes[index + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| PasarguardError::unprocessable("invalid percent escape"))?;
                let low = (bytes[index + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| PasarguardError::unprocessable("invalid percent escape"))?;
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
        .map_err(|_| PasarguardError::unprocessable("request body is not valid UTF-8"))
}

pub(super) fn parse_form(body: &Bytes) -> Result<BTreeMap<String, String>, PasarguardError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| PasarguardError::unprocessable("form body is not valid UTF-8"))?;
    let mut fields = BTreeMap::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        fields.insert(percent_decode(key)?, percent_decode(value)?);
    }
    Ok(fields)
}

pub(super) fn parse_query(raw: Option<&str>) -> Result<Vec<(String, String)>, PasarguardError> {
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

/// Split repeated and comma-separated list query parameters into unique values.
pub(super) fn query_list(query: &[(String, String)], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for raw in query_all(query, name) {
        for value in raw.split(',') {
            let value = value.trim();
            if !value.is_empty() && !values.iter().any(|existing| existing == value) {
                values.push(value.to_owned());
            }
        }
    }
    values
}

pub(super) async fn resolve_group_ids(
    state: &ApiState,
    group_ids: &[u64],
    now: u64,
) -> Result<Option<PasarguardGroupRecord>, PasarguardError> {
    if group_ids.is_empty() {
        return Ok(None);
    }
    if group_ids.len() > 1 {
        return Err(PasarguardError::conflict(
            "selected group_ids must belong to one Access Group",
        ));
    }
    let group_id = group_ids[0];
    let groups = state
        .store
        .list_pasarguard_groups(now)
        .await
        .map_err(store_error)?;
    let group = groups
        .into_iter()
        .find(|group| group.group_id == i64::try_from(group_id).unwrap_or(i64::MAX))
        .ok_or_else(|| PasarguardError::unprocessable(format!("Group {group_id} doesn't exist")))?;
    if !group.enabled {
        return Err(PasarguardError::unprocessable(format!(
            "Group {group_id} is disabled"
        )));
    }
    Ok(Some(group))
}

pub(super) fn group_ids_for(
    record: &PasarguardUserRecord,
    groups: &[PasarguardGroupRecord],
) -> Vec<i64> {
    let Some(access_group_id) = record.access_group_id.as_deref() else {
        return Vec::new();
    };
    groups
        .iter()
        .find(|group| group.access_group_id == access_group_id)
        .map(|group| vec![group.group_id])
        .unwrap_or_default()
}

pub(super) async fn assign_access_group(
    state: &ApiState,
    subscription_id: u64,
    access_group_id: &str,
    now: u64,
) -> Result<(), PasarguardError> {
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

pub(super) async fn openapi() -> axum::Json<Value> {
    axum::Json(json!({
        "openapi": "3.1.0",
        "info": {
            "title": "PasarGuard",
            "version": crate::panel::pasarguard_contract::PASARGUARD_CONTRACT_VERSION,
        },
        "paths": {},
    }))
}
