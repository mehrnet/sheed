//! Request parsing and frozen Marzban v0.8.4 response shaping.

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use serde_json::{Map, Value, json};

use super::MarzbanError;
use crate::store::{PasarguardUserRecord, PasarguardUserUpdate};

const PROXY_TYPES: [&str; 4] = ["vmess", "vless", "trojan", "shadowsocks"];
const RESET_STRATEGIES: [&str; 5] = ["no_reset", "day", "week", "month", "year"];

#[derive(Debug, Clone)]
pub struct ParsedUserCreate {
    pub username: String,
    pub status: String,
    pub expire: Option<u64>,
    pub data_limit: Option<u64>,
    pub data_limit_reset_strategy: String,
    pub note: Option<String>,
    pub proxies: Value,
    pub inbounds: Value,
    pub on_hold_timeout: Option<u64>,
    pub on_hold_expire_duration: Option<u64>,
    pub next_plan: Option<Value>,
    pub auto_delete_in_days: Option<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedUserModify {
    pub status: Option<String>,
    pub expire: Option<Option<u64>>,
    pub data_limit: Option<Option<u64>>,
    pub data_limit_reset_strategy: Option<String>,
    pub note: Option<Option<String>>,
    pub proxies: Option<Value>,
    pub inbounds: Option<Value>,
    pub on_hold_timeout: Option<Option<u64>>,
    pub on_hold_expire_duration: Option<Option<u64>>,
    pub next_plan: Option<Option<Value>>,
    pub auto_delete_in_days: Option<Option<i32>>,
}

pub fn iso(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|value| DateTime::<Utc>::from_timestamp(value, 0))
        .map(|value| value.format("%Y-%m-%dT%H:%M:%S").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00".to_owned())
}

pub fn parse_datetime(value: &Value, field: &str) -> Result<u64, MarzbanError> {
    let text = value
        .as_str()
        .ok_or_else(|| MarzbanError::unprocessable(format!("{field} must be a datetime")))?;
    parse_datetime_str(text)
        .map_err(|_| MarzbanError::unprocessable(format!("{field} must be an ISO 8601 datetime")))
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

fn number_as_u64(value: &Value, field: &str) -> Result<u64, MarzbanError> {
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
    Err(MarzbanError::unprocessable(format!(
        "{field} must be a non-negative integer"
    )))
}

pub fn optional_u64_or_zero(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<u64>, MarzbanError> {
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
) -> Result<Option<Option<u64>>, MarzbanError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = number_as_u64(value, field)?;
            Ok(Some((number > 0).then_some(number)))
        }
    }
}

fn optional_i32(object: &Map<String, Value>, field: &str) -> Result<Option<i32>, MarzbanError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = value.as_i64().ok_or_else(|| {
                MarzbanError::unprocessable(format!("{field} must be an integer"))
            })?;
            i32::try_from(number)
                .map(Some)
                .map_err(|_| MarzbanError::unprocessable(format!("{field} is out of range")))
        }
    }
}

fn optional_change_i32(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<Option<i32>>, MarzbanError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => Ok(Some(optional_i32(object, field)?)),
    }
}

fn validate_username(username: &str) -> Result<(), MarzbanError> {
    const MESSAGE: &str =
        "Username only can be 3 to 32 characters and contain a-z, 0-9, and underscores in between.";
    if !(3..=32).contains(&username.len()) {
        return Err(MarzbanError::unprocessable(MESSAGE));
    }
    let bytes = username.as_bytes();
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'@' | b'.');
    if !bytes.iter().all(|byte| allowed(*byte))
        || !bytes[..3]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return Err(MarzbanError::unprocessable(MESSAGE));
    }
    Ok(())
}

fn validate_reset_strategy(value: &str) -> Result<String, MarzbanError> {
    if RESET_STRATEGIES.contains(&value) {
        Ok(value.to_owned())
    } else {
        Err(MarzbanError::unprocessable(
            "data_limit_reset_strategy is invalid",
        ))
    }
}

fn validate_note(object: &Map<String, Value>) -> Result<Option<Option<String>>, MarzbanError> {
    match object.get("note") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(Value::String(value)) => {
            if value.chars().count() > 500 {
                return Err(MarzbanError::unprocessable(
                    "User's note can be a maximum of 500 characters",
                ));
            }
            Ok(Some((!value.is_empty()).then(|| value.clone())))
        }
        Some(_) => Err(MarzbanError::unprocessable("note must be a string")),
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

fn normalize_proxy_settings(proxy_type: &str, value: &Value) -> Result<Value, MarzbanError> {
    let object = value.as_object().ok_or_else(|| {
        MarzbanError::unprocessable(format!("proxies.{proxy_type} must be an object"))
    })?;
    let mut settings = object.clone();
    match proxy_type {
        "vmess" | "vless" => {
            match settings.get("id") {
                Some(Value::String(value)) if !value.is_empty() => {}
                Some(Value::Null) | None => {
                    settings.insert("id".into(), Value::String(new_uuid()));
                }
                Some(_) => {
                    return Err(MarzbanError::unprocessable(format!(
                        "proxies.{proxy_type}.id must be a UUID string"
                    )));
                }
            }
            if proxy_type == "vless" && !settings.contains_key("flow") {
                settings.insert("flow".into(), Value::String(String::new()));
            }
        }
        "trojan" => {
            match settings.get("password") {
                Some(Value::String(value)) if !value.is_empty() => {}
                Some(Value::Null) | None => {
                    settings.insert("password".into(), Value::String(new_password()));
                }
                Some(_) => {
                    return Err(MarzbanError::unprocessable(
                        "proxies.trojan.password must be a string",
                    ));
                }
            }
            if !settings.contains_key("flow") {
                settings.insert("flow".into(), Value::String(String::new()));
            }
        }
        "shadowsocks" => {
            match settings.get("password") {
                Some(Value::String(value)) if !value.is_empty() => {}
                Some(Value::Null) | None => {
                    settings.insert("password".into(), Value::String(new_password()));
                }
                Some(_) => {
                    return Err(MarzbanError::unprocessable(
                        "proxies.shadowsocks.password must be a string",
                    ));
                }
            }
            if !settings.contains_key("method") {
                settings.insert(
                    "method".into(),
                    Value::String("chacha20-ietf-poly1305".into()),
                );
            } else if !settings.get("method").is_some_and(Value::is_string) {
                return Err(MarzbanError::unprocessable(
                    "proxies.shadowsocks.method must be a string",
                ));
            }
        }
        _ => {}
    }
    Ok(Value::Object(settings))
}

pub fn normalize_proxies(value: &Value) -> Result<Value, MarzbanError> {
    let object = value
        .as_object()
        .ok_or_else(|| MarzbanError::unprocessable("proxies must be an object"))?;
    if object.is_empty() {
        return Err(MarzbanError::unprocessable(
            "Each user needs at least one proxy",
        ));
    }
    let mut normalized = Map::new();
    for (proxy_type, settings) in object {
        if !PROXY_TYPES.contains(&proxy_type.as_str()) {
            return Err(MarzbanError::unprocessable(format!(
                "proxies.{proxy_type} is not a supported protocol"
            )));
        }
        normalized.insert(
            proxy_type.clone(),
            normalize_proxy_settings(proxy_type, settings)?,
        );
    }
    Ok(Value::Object(normalized))
}

fn inbound_lists(value: Option<&Value>) -> Result<Map<String, Value>, MarzbanError> {
    let Some(value) = value else {
        return Ok(Map::new());
    };
    if value.is_null() {
        return Ok(Map::new());
    }
    let object = value
        .as_object()
        .ok_or_else(|| MarzbanError::unprocessable("inbounds must be an object"))?;
    let mut normalized = Map::new();
    for (proxy_type, tags) in object {
        let array = tags
            .as_array()
            .ok_or_else(|| MarzbanError::unprocessable("inbound tags must be arrays"))?;
        let mut out = Vec::with_capacity(array.len());
        for tag in array {
            let tag = tag
                .as_str()
                .ok_or_else(|| MarzbanError::unprocessable("inbound tags must be strings"))?;
            out.push(Value::String(tag.to_owned()));
        }
        normalized.insert(proxy_type.clone(), Value::Array(out));
    }
    Ok(normalized)
}

pub fn normalize_inbounds(
    existing: Option<&Value>,
    provided: Option<&Value>,
    proxies: &Value,
) -> Result<Value, MarzbanError> {
    let existing = inbound_lists(existing)?;
    let provided = inbound_lists(provided)?;
    let proxy_object = proxies.as_object().cloned().unwrap_or_default();
    let mut normalized = Map::new();
    for proxy_type in proxy_object.keys() {
        let tags = provided
            .get(proxy_type)
            .or_else(|| existing.get(proxy_type))
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        normalized.insert(proxy_type.clone(), tags);
    }
    Ok(Value::Object(normalized))
}

fn parse_next_plan_value(value: &Value) -> Result<Value, MarzbanError> {
    let object = value
        .as_object()
        .ok_or_else(|| MarzbanError::unprocessable("next_plan must be an object"))?;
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
            return Err(MarzbanError::unprocessable(
                "next_plan.add_remaining_traffic must be a boolean",
            ));
        }
    };
    let fire_on_either = match object.get("fire_on_either") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return Err(MarzbanError::unprocessable(
                "next_plan.fire_on_either must be a boolean",
            ));
        }
    };
    Ok(json!({
        "data_limit": data_limit,
        "expire": expire,
        "add_remaining_traffic": add_remaining_traffic,
        "fire_on_either": fire_on_either,
    }))
}

fn parse_next_plan(object: &Map<String, Value>) -> Result<Option<Value>, MarzbanError> {
    match object.get("next_plan") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => parse_next_plan_value(value).map(Some),
    }
}

pub fn parse_user_create(object: &Map<String, Value>) -> Result<ParsedUserCreate, MarzbanError> {
    let username = object
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| MarzbanError::unprocessable("username is required"))?
        .to_owned();
    validate_username(&username)?;
    let proxies_value = object
        .get("proxies")
        .ok_or_else(|| MarzbanError::unprocessable("proxies is required"))?;
    let proxies = normalize_proxies(proxies_value)?;
    let inbounds = normalize_inbounds(None, object.get("inbounds"), &proxies)?;
    let expire = optional_u64_or_zero(object, "expire")?;
    let data_limit = optional_u64_or_zero(object, "data_limit")?;
    let status = match object.get("status") {
        None | Some(Value::Null) => "active".to_owned(),
        Some(Value::String(value)) if matches!(value.as_str(), "active" | "on_hold") => {
            value.clone()
        }
        Some(_) => {
            return Err(MarzbanError::unprocessable(
                "status must be active or on_hold",
            ));
        }
    };
    let data_limit_reset_strategy = match object.get("data_limit_reset_strategy") {
        None | Some(Value::Null) => "no_reset".to_owned(),
        Some(Value::String(value)) => validate_reset_strategy(value)?,
        Some(_) => {
            return Err(MarzbanError::unprocessable(
                "data_limit_reset_strategy must be a string",
            ));
        }
    };
    let note = validate_note(object)?.unwrap_or(None);
    let on_hold_timeout = match object.get("on_hold_timeout") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_datetime(value, "on_hold_timeout")?),
    };
    let on_hold_expire_duration = optional_u64_or_zero(object, "on_hold_expire_duration")?;
    if status == "on_hold" {
        let Some(duration) = on_hold_expire_duration else {
            return Err(MarzbanError::unprocessable(
                "User cannot be on hold without a valid on_hold_expire_duration.",
            ));
        };
        if duration == 0 {
            return Err(MarzbanError::unprocessable(
                "User cannot be on hold without a valid on_hold_expire_duration.",
            ));
        }
        if expire.is_some() {
            return Err(MarzbanError::unprocessable(
                "User cannot be on hold with specified expire.",
            ));
        }
    }
    let next_plan = parse_next_plan(object)?;
    let auto_delete_in_days = optional_i32(object, "auto_delete_in_days")?;
    Ok(ParsedUserCreate {
        username,
        status,
        expire,
        data_limit,
        data_limit_reset_strategy,
        note,
        proxies,
        inbounds,
        on_hold_timeout,
        on_hold_expire_duration,
        next_plan,
        auto_delete_in_days,
    })
}

pub fn parse_user_modify(object: &Map<String, Value>) -> Result<ParsedUserModify, MarzbanError> {
    let status = match object.get("status") {
        None | Some(Value::Null) => None,
        Some(Value::String(value))
            if matches!(value.as_str(), "active" | "disabled" | "on_hold") =>
        {
            Some(value.clone())
        }
        Some(_) => {
            return Err(MarzbanError::unprocessable(
                "status must be active, disabled, or on_hold",
            ));
        }
    };
    let expire = optional_change_u64(object, "expire")?;
    let data_limit = optional_change_u64(object, "data_limit")?;
    let data_limit_reset_strategy = match object.get("data_limit_reset_strategy") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(validate_reset_strategy(value)?),
        Some(_) => {
            return Err(MarzbanError::unprocessable(
                "data_limit_reset_strategy must be a string",
            ));
        }
    };
    let note = validate_note(object)?;
    let proxies = match object.get("proxies") {
        None | Some(Value::Null) => None,
        Some(value) if value.as_object().is_some_and(Map::is_empty) => None,
        Some(value) => Some(normalize_proxies(value)?),
    };
    let inbounds = match object.get("inbounds") {
        None | Some(Value::Null) => None,
        Some(value) if value.as_object().is_some_and(Map::is_empty) => None,
        Some(value) => {
            inbound_lists(Some(value))?;
            Some(value.clone())
        }
    };
    let on_hold_timeout = match object.get("on_hold_timeout") {
        None | Some(Value::Null) => None,
        Some(value) => Some(Some(parse_datetime(value, "on_hold_timeout")?)),
    };
    let on_hold_expire_duration = match object.get("on_hold_expire_duration") {
        None | Some(Value::Null) => None,
        Some(_) => Some(optional_u64_or_zero(object, "on_hold_expire_duration")?),
    };
    let next_plan = match object.get("next_plan") {
        None | Some(Value::Null) => Some(None),
        Some(value) => Some(Some(parse_next_plan_value(value)?)),
    };
    let auto_delete_in_days = optional_change_i32(object, "auto_delete_in_days")?;
    Ok(ParsedUserModify {
        status,
        expire,
        data_limit,
        data_limit_reset_strategy,
        note,
        proxies,
        inbounds,
        on_hold_timeout,
        on_hold_expire_duration,
        next_plan,
        auto_delete_in_days,
    })
}

pub fn build_update(
    record: &PasarguardUserRecord,
    modify: ParsedUserModify,
) -> Result<PasarguardUserUpdate, MarzbanError> {
    let proxies = modify
        .proxies
        .clone()
        .unwrap_or_else(|| marzban_proxies(record));
    let existing_inbounds = marzban_inbounds_for(record, &proxies);
    let inbounds =
        normalize_inbounds(Some(&existing_inbounds), modify.inbounds.as_ref(), &proxies)?;
    let status = modify.status.unwrap_or_else(|| record.status.clone());
    let expire = match modify.expire {
        Some(expire) => expire,
        None => quota_expiry(record),
    };
    let on_hold_expire_duration = match modify.on_hold_expire_duration {
        Some(duration) => duration,
        None => record.on_hold_expire_duration,
    };
    if status == "on_hold" {
        if on_hold_expire_duration.unwrap_or(0) == 0 {
            return Err(MarzbanError::unprocessable(
                "User cannot be on hold without a valid on_hold_expire_duration.",
            ));
        }
        if expire.is_some() {
            return Err(MarzbanError::unprocessable(
                "User cannot be on hold with specified expire.",
            ));
        }
    }
    Ok(PasarguardUserUpdate {
        status,
        data_limit_reset_strategy: modify
            .data_limit_reset_strategy
            .unwrap_or_else(|| record.data_limit_reset_strategy.clone()),
        note: match modify.note {
            Some(note) => note,
            None => record.note.clone(),
        },
        proxy_settings: proxies,
        marzban_inbounds: Some(inbounds),
        on_hold_timeout: match modify.on_hold_timeout {
            Some(value) => value,
            None => record.on_hold_timeout,
        },
        on_hold_expire_duration,
        next_plan: modify.next_plan.unwrap_or_else(|| record.next_plan.clone()),
        auto_delete_in_days: match modify.auto_delete_in_days {
            Some(value) => value,
            None => record.auto_delete_in_days,
        },
        hwid_limit: record.hwid_limit,
        quota_bytes: modify.data_limit,
        quota_expires_at: modify.expire,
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

/// Project the shared stored proxy metadata into Marzban's proxies shape.
pub fn marzban_proxies(record: &PasarguardUserRecord) -> Value {
    let Some(stored) = record.proxy_settings.as_object() else {
        return Value::Object(Map::new());
    };
    let mut proxies = Map::new();
    for protocol in PROXY_TYPES {
        if let Some(settings) = stored.get(protocol) {
            let normalized =
                normalize_proxy_settings(protocol, settings).unwrap_or_else(|_| settings.clone());
            proxies.insert(protocol.to_owned(), normalized);
        }
    }
    Value::Object(proxies)
}

fn derived_inbounds(record: &PasarguardUserRecord, proxies: &Value) -> Value {
    let mut inbounds = Map::new();
    let Some(object) = proxies.as_object() else {
        return Value::Object(inbounds);
    };
    for proxy_type in object.keys() {
        let tags = record
            .access_group_id
            .as_ref()
            .map(|group| vec![Value::String(group.clone())])
            .unwrap_or_default();
        inbounds.insert(proxy_type.clone(), Value::Array(tags));
    }
    Value::Object(inbounds)
}

pub fn marzban_inbounds_for(record: &PasarguardUserRecord, proxies: &Value) -> Value {
    record
        .marzban_inbounds
        .clone()
        .unwrap_or_else(|| derived_inbounds(record, proxies))
}

pub fn user_response(
    subscription_base_url: &str,
    record: &PasarguardUserRecord,
    now: u64,
) -> Value {
    let used = used_traffic(record);
    let subscription_url = record
        .subscription_token
        .as_deref()
        .map(|token| crate::subscription_token::url_from_base(subscription_base_url, token))
        .unwrap_or_default();
    let proxies = marzban_proxies(record);
    let inbounds = marzban_inbounds_for(record, &proxies);
    let proxy_types: Vec<String> = proxies
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    let mut excluded = Map::new();
    for proxy_type in proxy_types {
        excluded.insert(proxy_type, Value::Array(Vec::new()));
    }
    let admin = record.manager_username.as_ref().map(|username| {
        json!({
            "username": username,
            "is_sudo": record.manager_is_sudo,
            "telegram_id": null,
            "discord_webhook": null,
            "users_usage": 0,
        })
    });
    json!({
        "username": &record.username,
        "proxies": &proxies,
        "expire": quota_expiry(record),
        "data_limit": quota_bytes(record),
        "data_limit_reset_strategy": &record.data_limit_reset_strategy,
        "inbounds": &inbounds,
        "note": &record.note,
        "sub_updated_at": null,
        "sub_last_user_agent": null,
        "online_at": null,
        "on_hold_expire_duration": record.on_hold_expire_duration,
        "on_hold_timeout": record.on_hold_timeout.map(iso),
        "auto_delete_in_days": record.auto_delete_in_days,
        "next_plan": &record.next_plan,
        "status": effective_status(record, now),
        "used_traffic": used,
        "lifetime_used_traffic": record.reset_used_traffic.saturating_add(used),
        "created_at": iso(record.created_at),
        "links": [],
        "subscription_url": subscription_url,
        "excluded_inbounds": excluded,
        "admin": admin,
    })
}

pub fn revoke_proxies(proxies: &Value) -> Value {
    let mut object = proxies.as_object().cloned().unwrap_or_default();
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

pub fn admin_response(username: &str, is_sudo: bool, users_usage: u64) -> Value {
    json!({
        "username": username,
        "is_sudo": is_sudo,
        "telegram_id": null,
        "discord_webhook": null,
        "users_usage": users_usage,
    })
}
