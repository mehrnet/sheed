//! Request parsing and PasarGuard v5.6.0 response shaping.

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use serde_json::{Map, Value, json};

use super::PasarguardError;
use crate::store::{PasarguardUserRecord, PasarguardUserUpdate};

const PROXY_TYPES: [&str; 7] = [
    "vmess",
    "vless",
    "trojan",
    "shadowsocks",
    "wireguard",
    "hysteria",
    "masque",
];
const RESET_STRATEGIES: [&str; 5] = ["no_reset", "day", "week", "month", "year"];

#[derive(Debug, Clone)]
pub struct ParsedUserCreate {
    pub username: String,
    pub status: String,
    pub expire: Option<u64>,
    pub data_limit: Option<u64>,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxy_settings: Value,
    pub group_ids: Vec<u64>,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
    pub hwid_limit: Option<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedUserModify {
    pub status: Option<String>,
    pub expire: Option<Option<u64>>,
    pub data_limit: Option<Option<u64>>,
    pub data_limit_reset_strategy: Option<String>,
    pub note: Option<Option<String>>,
    pub proxy_settings: Option<Value>,
    pub group_ids: Option<Vec<u64>>,
    pub on_hold_timeout: Option<Option<u64>>,
    pub on_hold_expire_duration: Option<Option<u64>>,
    pub next_plan: Option<Option<Value>>,
    pub auto_delete_in_days: Option<Option<i32>>,
    pub hwid_limit: Option<Option<i32>>,
}

pub fn iso(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|value| DateTime::<Utc>::from_timestamp(value, 0))
        .map(|value| value.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

pub fn parse_datetime(value: &Value, field: &str) -> Result<u64, PasarguardError> {
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    let text = value
        .as_str()
        .ok_or_else(|| PasarguardError::unprocessable(format!("{field} must be a datetime")))?;
    parse_datetime_str(text).map_err(|_| {
        PasarguardError::unprocessable(format!("{field} must be an ISO 8601 datetime"))
    })
}

pub fn parse_datetime_str(text: &str) -> Result<u64, ()> {
    if let Ok(parsed) = DateTime::parse_from_rfc3339(text) {
        return u64::try_from(parsed.timestamp()).map_err(|_| ());
    }
    if let Ok(parsed) = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S") {
        return u64::try_from(parsed.and_utc().timestamp()).map_err(|_| ());
    }
    if let Ok(parsed) = NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f") {
        return u64::try_from(parsed.and_utc().timestamp()).map_err(|_| ());
    }
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return u64::try_from(date.and_hms_opt(0, 0, 0).ok_or(())?.and_utc().timestamp())
            .map_err(|_| ());
    }
    Err(())
}

fn number_as_u64(value: &Value, field: &str) -> Result<u64, PasarguardError> {
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    if let Some(number) = value.as_f64()
        && number.is_finite()
        && number >= 0.0
        && number.fract() == 0.0
        && number <= u64::MAX as f64
    {
        return Ok(number as u64);
    }
    Err(PasarguardError::unprocessable(format!(
        "{field} must be a non-negative integer"
    )))
}

fn optional_u64_or_zero(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<u64>, PasarguardError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = number_as_u64(value, field)?;
            Ok((number > 0).then_some(number))
        }
    }
}

fn optional_change_u64(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<u64>>, PasarguardError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = number_as_u64(value, field)?;
            Ok(Some((number > 0).then_some(number)))
        }
    }
}

fn parse_expire_change(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<u64>>, PasarguardError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let raw = number
                .as_u64()
                .ok_or_else(|| PasarguardError::unprocessable(format!("{field} is invalid")))?;
            Ok(Some((raw > 0).then_some(raw)))
        }
        Some(Value::String(text)) if text.is_empty() => Ok(Some(None)),
        Some(value) => {
            let parsed = parse_datetime(value, field)?;
            Ok(Some((parsed > 0).then_some(parsed)))
        }
    }
}

fn parse_expire(object: &Map<String, Value>, field: &str) -> Result<Option<u64>, PasarguardError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let raw = number
                .as_u64()
                .ok_or_else(|| PasarguardError::unprocessable(format!("{field} is invalid")))?;
            Ok((raw > 0).then_some(raw))
        }
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(value) => {
            let parsed = parse_datetime(value, field)?;
            Ok((parsed > 0).then_some(parsed))
        }
    }
}

fn parse_timeout(object: &Map<String, Value>, field: &str) -> Result<Option<u64>, PasarguardError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => {
            let raw = number
                .as_u64()
                .ok_or_else(|| PasarguardError::unprocessable(format!("{field} is invalid")))?;
            Ok((raw > 0).then_some(raw))
        }
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(value) => {
            let parsed = parse_datetime(value, field)?;
            Ok((parsed > 0).then_some(parsed))
        }
    }
}

fn parse_timeout_change(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<u64>>, PasarguardError> {
    match object.get(field) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(_) => Ok(Some(parse_timeout(object, field)?)),
    }
}

fn optional_i32(object: &Map<String, Value>, field: &str) -> Result<Option<i32>, PasarguardError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = value.as_i64().ok_or_else(|| {
                PasarguardError::unprocessable(format!("{field} must be an integer"))
            })?;
            i32::try_from(number)
                .map(Some)
                .map_err(|_| PasarguardError::unprocessable(format!("{field} is out of range")))
        }
    }
}

fn optional_change_i32(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<i32>>, PasarguardError> {
    match object.get(field) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(_) => Ok(Some(optional_i32(object, field)?)),
    }
}

pub fn validate_username(username: &str) -> Result<(), PasarguardError> {
    if !(3..=128).contains(&username.chars().count()) {
        return Err(PasarguardError::unprocessable(
            "Username only can be 3 to 128 characters.",
        ));
    }
    if !username
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '@' | '.'))
    {
        return Err(PasarguardError::unprocessable(
            "Username can only contain alphanumeric characters, -, _, @, and .",
        ));
    }
    let bytes = username.as_bytes();
    if bytes
        .windows(2)
        .any(|pair| matches!(pair[0], b'-' | b'_' | b'@' | b'.') && pair[0] == pair[1])
    {
        return Err(PasarguardError::unprocessable(
            "Username cannot have consecutive special characters",
        ));
    }
    Ok(())
}

fn validate_reset_strategy(value: &str) -> Result<String, PasarguardError> {
    if RESET_STRATEGIES.contains(&value) {
        Ok(value.to_owned())
    } else {
        Err(PasarguardError::unprocessable(
            "data_limit_reset_strategy is invalid",
        ))
    }
}

fn validate_note(object: &Map<String, Value>) -> Result<Option<Option<String>>, PasarguardError> {
    match object.get("note") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(value)) => {
            if value.chars().count() > 500 {
                return Err(PasarguardError::unprocessable(
                    "User's note can be a maximum of 500 characters",
                ));
            }
            Ok(Some((!value.is_empty()).then(|| value.clone())))
        }
        Some(_) => Err(PasarguardError::unprocessable("note must be a string")),
    }
}

fn new_uuid() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn new_password() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    bytes
        .iter()
        .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char)
        .collect()
}

pub fn default_proxy_settings() -> Value {
    json!({
        "vmess": { "id": new_uuid() },
        "vless": { "id": new_uuid() },
        "trojan": { "password": new_password() },
        "shadowsocks": {
            "password": new_password(),
            "method": "chacha20-ietf-poly1305",
        },
        "wireguard": {
            "private_key": null,
            "public_key": null,
            "peer_ips": [],
        },
        "hysteria": { "auth": new_password() },
        "masque": { "password": new_password() },
    })
}

pub fn normalize_proxy_settings(value: Option<&Value>) -> Result<Value, PasarguardError> {
    let Some(value) = value else {
        return Ok(default_proxy_settings());
    };
    if value.is_null() {
        return Ok(default_proxy_settings());
    }
    let object = value
        .as_object()
        .ok_or_else(|| PasarguardError::unprocessable("proxy_settings must be an object"))?;
    let mut normalized = Map::new();
    for (protocol, settings) in object {
        if !PROXY_TYPES.contains(&protocol.as_str()) {
            continue;
        }
        if !settings.is_object() {
            return Err(PasarguardError::unprocessable(format!(
                "proxy_settings.{protocol} must be an object"
            )));
        }
        normalized.insert(protocol.clone(), settings.clone());
    }
    if normalized.is_empty() {
        return Ok(default_proxy_settings());
    }
    Ok(Value::Object(normalized))
}

fn normalize_proxy_settings_for_update(value: &Value) -> Result<Value, PasarguardError> {
    normalize_proxy_settings(Some(value))
}

fn parse_group_ids(object: &Map<String, Value>) -> Result<Option<Vec<u64>>, PasarguardError> {
    match object.get("group_ids") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(Vec::new())),
        Some(Value::Array(items)) => {
            let mut ids = Vec::new();
            for item in items {
                let id = number_as_u64(item, "group_ids")?;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            Ok(Some(ids))
        }
        Some(_) => Err(PasarguardError::unprocessable(
            "group_ids must be an array of integers",
        )),
    }
}

fn parse_next_plan_value(value: &Value) -> Result<Value, PasarguardError> {
    let object = value
        .as_object()
        .ok_or_else(|| PasarguardError::unprocessable("next_plan must be an object"))?;
    let user_template_id = match object.get("user_template_id") {
        None | Some(Value::Null) => Value::Null,
        Some(value) => Value::Number(number_as_u64(value, "next_plan.user_template_id")?.into()),
    };
    let data_limit = match object.get("data_limit") {
        None | Some(Value::Null) => Value::Null,
        Some(value) => Value::Number(number_as_u64(value, "next_plan.data_limit")?.into()),
    };
    let expire = match object.get("expire") {
        None | Some(Value::Null) => Value::Null,
        Some(value) => Value::Number(number_as_u64(value, "next_plan.expire")?.into()),
    };
    let add_remaining_traffic = match object.get("add_remaining_traffic") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return Err(PasarguardError::unprocessable(
                "next_plan.add_remaining_traffic must be a boolean",
            ));
        }
    };
    Ok(json!({
        "user_template_id": user_template_id,
        "data_limit": data_limit,
        "expire": expire,
        "add_remaining_traffic": add_remaining_traffic,
    }))
}

fn parse_next_plan(object: &Map<String, Value>) -> Result<Option<Value>, PasarguardError> {
    match object.get("next_plan") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_next_plan_value(value).map(Some),
    }
}

pub fn parse_user_create(object: &Map<String, Value>) -> Result<ParsedUserCreate, PasarguardError> {
    let username = object
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| PasarguardError::unprocessable("username is required"))?
        .to_owned();
    validate_username(&username)?;
    let proxy_settings = normalize_proxy_settings(object.get("proxy_settings"))?;
    let group_ids = parse_group_ids(object)?.unwrap_or_default();
    let expire = parse_expire(object, "expire")?;
    let data_limit = optional_u64_or_zero(object, "data_limit")?;
    let status = match object.get("status") {
        None | Some(Value::Null) => "active".to_owned(),
        Some(Value::String(value)) if matches!(value.as_str(), "active" | "on_hold") => {
            value.clone()
        }
        Some(_) => {
            return Err(PasarguardError::unprocessable(
                "status must be active or on_hold",
            ));
        }
    };
    let data_limit_reset_strategy = match object.get("data_limit_reset_strategy") {
        None | Some(Value::Null) => "no_reset".to_owned(),
        Some(Value::String(value)) => validate_reset_strategy(value)?,
        Some(_) => {
            return Err(PasarguardError::unprocessable(
                "data_limit_reset_strategy must be a string",
            ));
        }
    };
    let note = validate_note(object)?.unwrap_or(None);
    let on_hold_timeout = parse_timeout(object, "on_hold_timeout")?;
    let on_hold_expire_duration = optional_u64_or_zero(object, "on_hold_expire_duration")?;
    if status == "on_hold" {
        if on_hold_expire_duration.unwrap_or(0) == 0 {
            return Err(PasarguardError::unprocessable(
                "User cannot be on hold without a valid on_hold_expire_duration.",
            ));
        }
        if expire.is_some() {
            return Err(PasarguardError::unprocessable(
                "User cannot be on hold with specified expire.",
            ));
        }
    }
    let next_plan = parse_next_plan(object)?;
    let auto_delete_in_days = optional_i32(object, "auto_delete_in_days")?;
    let hwid_limit = optional_i32(object, "hwid_limit")?;
    if auto_delete_in_days.is_some_and(|value| value < 0) {
        return Err(PasarguardError::unprocessable(
            "auto_delete_in_days must not be negative",
        ));
    }
    if hwid_limit.is_some_and(|value| value < 0) {
        return Err(PasarguardError::unprocessable(
            "hwid_limit must not be negative",
        ));
    }
    Ok(ParsedUserCreate {
        username,
        status,
        expire,
        data_limit,
        data_limit_reset_strategy,
        note,
        proxy_settings,
        group_ids,
        on_hold_timeout,
        on_hold_expire_duration,
        next_plan,
        auto_delete_in_days,
        hwid_limit,
    })
}

pub fn parse_user_modify(object: &Map<String, Value>) -> Result<ParsedUserModify, PasarguardError> {
    let status = match object.get("status") {
        None | Some(Value::Null) => None,
        Some(Value::String(value))
            if matches!(value.as_str(), "active" | "disabled" | "on_hold") =>
        {
            Some(value.clone())
        }
        Some(_) => {
            return Err(PasarguardError::unprocessable(
                "status must be active, disabled, or on_hold",
            ));
        }
    };
    let expire = parse_expire_change(object, "expire")?;
    let data_limit = optional_change_u64(object, "data_limit")?;
    let data_limit_reset_strategy = match object.get("data_limit_reset_strategy") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(validate_reset_strategy(value)?),
        Some(_) => {
            return Err(PasarguardError::unprocessable(
                "data_limit_reset_strategy must be a string",
            ));
        }
    };
    let note = validate_note(object)?;
    let proxy_settings = match object.get("proxy_settings") {
        None | Some(Value::Null) => None,
        Some(value) => Some(normalize_proxy_settings_for_update(value)?),
    };
    let group_ids = parse_group_ids(object)?;
    let on_hold_timeout = parse_timeout_change(object, "on_hold_timeout")?;
    let on_hold_expire_duration = optional_change_u64(object, "on_hold_expire_duration")?;
    let next_plan = match object.get("next_plan") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(value) => Some(Some(parse_next_plan_value(value)?)),
    };
    let auto_delete_in_days = optional_change_i32(object, "auto_delete_in_days")?;
    if auto_delete_in_days
        .and_then(|value| value)
        .is_some_and(|value| value < 0)
    {
        return Err(PasarguardError::unprocessable(
            "auto_delete_in_days must not be negative",
        ));
    }
    let hwid_limit = optional_change_i32(object, "hwid_limit")?;
    if hwid_limit
        .and_then(|value| value)
        .is_some_and(|value| value < 0)
    {
        return Err(PasarguardError::unprocessable(
            "hwid_limit must not be negative",
        ));
    }
    Ok(ParsedUserModify {
        status,
        expire,
        data_limit,
        data_limit_reset_strategy,
        note,
        proxy_settings,
        group_ids,
        on_hold_timeout,
        on_hold_expire_duration,
        next_plan,
        auto_delete_in_days,
        hwid_limit,
    })
}

pub fn build_update(
    record: &PasarguardUserRecord,
    modify: ParsedUserModify,
) -> Result<PasarguardUserUpdate, PasarguardError> {
    let proxy_settings = modify
        .proxy_settings
        .unwrap_or_else(|| record.proxy_settings.clone());
    let status = modify.status.unwrap_or_else(|| record.status.clone());
    let status_became_on_hold = status == "on_hold" && record.status != "on_hold";
    let expire = match modify.expire {
        Some(expire) => expire,
        None if status_became_on_hold => None,
        None => quota_expiry(record),
    };
    let on_hold_expire_duration = match modify.on_hold_expire_duration {
        Some(duration) => duration,
        None => record.on_hold_expire_duration,
    };
    if status == "on_hold" {
        if on_hold_expire_duration.unwrap_or(0) == 0 {
            return Err(PasarguardError::unprocessable(
                "User cannot be on hold without a valid on_hold_expire_duration.",
            ));
        }
        if expire.is_some() {
            return Err(PasarguardError::unprocessable(
                "User cannot be on hold with specified expire.",
            ));
        }
    }
    let activated_from_on_hold = record.status == "on_hold" && status == "active";
    Ok(PasarguardUserUpdate {
        status,
        data_limit_reset_strategy: modify
            .data_limit_reset_strategy
            .unwrap_or_else(|| record.data_limit_reset_strategy.clone()),
        note: match modify.note {
            Some(note) => note,
            None => record.note.clone(),
        },
        proxy_settings,
        marzban_inbounds: record.marzban_inbounds.clone(),
        on_hold_timeout: if activated_from_on_hold {
            None
        } else {
            match modify.on_hold_timeout {
                Some(value) => value,
                None => record.on_hold_timeout,
            }
        },
        on_hold_expire_duration: if activated_from_on_hold {
            None
        } else {
            on_hold_expire_duration
        },
        next_plan: modify.next_plan.unwrap_or_else(|| record.next_plan.clone()),
        auto_delete_in_days: match modify.auto_delete_in_days {
            Some(value) => value,
            None => record.auto_delete_in_days,
        },
        hwid_limit: match modify.hwid_limit {
            Some(value) => value,
            None => record.hwid_limit,
        },
        quota_bytes: modify.data_limit,
        quota_expires_at: if modify.expire.is_some() || status_became_on_hold {
            Some(expire)
        } else {
            None
        },
    })
}

fn quota(record: &PasarguardUserRecord) -> Option<&crate::billing::QuotaState> {
    record
        .persisted
        .subscription
        .quota(0)
        .or_else(|| record.persisted.subscription.quotas().first())
}

pub fn quota_expiry(record: &PasarguardUserRecord) -> Option<u64> {
    quota(record).and_then(|quota| quota.terms().expires_at)
}

pub fn quota_bytes(record: &PasarguardUserRecord) -> Option<u64> {
    quota(record).and_then(|quota| quota.terms().bytes)
}

pub fn used_traffic(record: &PasarguardUserRecord) -> u64 {
    let used = quota(record).map_or(0, |quota| quota.used_bytes());
    used.saturating_add(record.overage_bytes)
}

pub fn effective_status(record: &PasarguardUserRecord, now: u64) -> &'static str {
    match record.status.as_str() {
        "disabled" => return "disabled",
        "on_hold" => return "on_hold",
        _ => {}
    }
    if quota_expiry(record).is_some_and(|expire| expire <= now) {
        return "expired";
    }
    if quota(record).is_some_and(|quota| quota.exhausted()) {
        return "limited";
    }
    "active"
}

pub fn user_response(
    subscription_base_url: &str,
    record: &PasarguardUserRecord,
    group_ids: &[i64],
    now: u64,
) -> Value {
    let used = used_traffic(record);
    let subscription_url = record
        .subscription_token
        .as_deref()
        .map(|token| crate::subscription_token::url_from_base(subscription_base_url, token))
        .unwrap_or_default();
    let admin = record
        .managed_by
        .zip(record.manager_username.as_ref())
        .map(|(id, username)| json!({ "id": id, "username": username }));
    json!({
        "id": record.persisted.id,
        "username": &record.username,
        "proxy_settings": &record.proxy_settings,
        "expire": quota_expiry(record).map(iso),
        "data_limit": quota_bytes(record),
        "data_limit_reset_strategy": &record.data_limit_reset_strategy,
        "note": &record.note,
        "on_hold_expire_duration": record.on_hold_expire_duration,
        "on_hold_timeout": record.on_hold_timeout.map(iso),
        "group_ids": group_ids,
        "auto_delete_in_days": record.auto_delete_in_days,
        "hwid_limit": record.hwid_limit,
        "next_plan": &record.next_plan,
        "status": effective_status(record, now),
        "used_traffic": used,
        "lifetime_used_traffic": record.reset_used_traffic.saturating_add(used),
        "created_at": iso(record.created_at),
        "edit_at": iso(record.updated_at),
        "online_at": null,
        "subscription_url": subscription_url,
        "admin": admin,
        "hwid_count": 0,
    })
}

pub fn revoke_proxy_settings(settings: &Value) -> Value {
    let mut object = settings.as_object().cloned().unwrap_or_default();
    for (proxy_type, settings) in &mut object {
        let Some(settings) = settings.as_object_mut() else {
            continue;
        };
        match proxy_type.as_str() {
            "vmess" | "vless" => {
                settings.insert("id".into(), Value::String(new_uuid()));
            }
            "trojan" | "shadowsocks" | "masque" => {
                settings.insert("password".into(), Value::String(new_password()));
            }
            "hysteria" => {
                settings.insert("auth".into(), Value::String(new_password()));
            }
            "wireguard" => {
                settings.insert("private_key".into(), Value::Null);
                settings.insert("public_key".into(), Value::Null);
            }
            _ => {}
        }
    }
    Value::Object(object)
}
