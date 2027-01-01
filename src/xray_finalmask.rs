//! FinalMask normalization and legacy fragment/noise dialer settings.
//!
//! Xray accepts `streamSettings.finalmask` for advanced packet shaping and a
//! separate freedom `dialer` outbound for legacy fragment/noise settings.
//! PasarGuard stores FinalMask using several historical spellings; normalizing
//! them in one place keeps panel validation, links, and node configs aligned.

use serde_json::{Map, Value, json};

/// Normalize a FinalMask object for Xray `streamSettings.finalmask`.
pub fn normalize(value: &Value) -> Result<Value, String> {
    let parsed;
    let root = match value {
        Value::String(text) => {
            parsed = serde_json::from_str::<Value>(text)
                .map_err(|error| format!("finalmask JSON is invalid: {error}"))?;
            &parsed
        }
        other => other,
    };
    let object = root
        .as_object()
        .ok_or_else(|| "finalmask must be a JSON object".to_owned())?;
    let mut out = Map::new();
    for (key, val) in object {
        let canonical = if key == "quic_params" {
            "quicParams"
        } else {
            key.as_str()
        };
        if val.is_null() {
            continue;
        }
        let normalized = match canonical {
            "tcp" => normalize_layers(val, true)?,
            "udp" => normalize_layers(val, false)?,
            "quicParams" => normalize_quic_params(val)?,
            _ => strip_nulls(val.clone()),
        };
        out.insert(canonical.to_owned(), normalized);
    }
    validate_udphop_layers(&out)?;
    Ok(Value::Object(out))
}

/// Compact JSON for the `fm` share-link parameter.
pub fn compact(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned())
}

/// Remove server-only `filter` layers from a FinalMask for client output.
pub fn client_view(value: &Value) -> Option<Value> {
    let Some(object) = value.as_object() else {
        return Some(value.clone());
    };
    let mut result = object.clone();
    for key in ["tcp", "udp"] {
        let Some(layers) = object.get(key).and_then(Value::as_array) else {
            continue;
        };
        let kept: Vec<Value> = layers
            .iter()
            .filter(|layer| {
                !layer
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("filter"))
            })
            .cloned()
            .collect();
        if kept.len() != layers.len() {
            if kept.is_empty() {
                result.remove(key);
            } else {
                result.insert(key.to_owned(), Value::Array(kept));
            }
        }
    }
    let meaningful = result.values().any(|value| match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        _ => true,
    });
    meaningful.then_some(Value::Object(result))
}

fn normalize_layers(value: &Value, tcp: bool) -> Result<Value, String> {
    let label = if tcp { "tcp" } else { "udp" };
    let items = value
        .as_array()
        .ok_or_else(|| format!("finalmask.{label} must be an array"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let layer = item
            .as_object()
            .ok_or_else(|| format!("finalmask.{label} layers must be objects"))?;
        let kind = layer
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("finalmask.{label} layer needs a type"))?;
        let kind_lower = kind.to_ascii_lowercase();
        let raw_settings = layer.get("settings").cloned().unwrap_or_else(|| json!({}));
        let settings = raw_settings
            .as_object()
            .ok_or_else(|| format!("finalmask.{label} `{kind}` settings must be an object"))?;
        let normalized = match kind_lower.as_str() {
            "fragment" if tcp => normalize_fragment(settings),
            "header-custom" => normalize_header_custom(settings, tcp),
            "noise" if !tcp => normalize_noise(settings),
            "xdns" if !tcp => normalize_xdns(settings),
            "xicmp" if !tcp => normalize_xicmp(settings),
            "udphop" if !tcp => normalize_udphop(settings),
            _ => Ok(strip_nulls(Value::Object(settings.clone()))),
        }?;
        let mut entry = Map::new();
        entry.insert("type".into(), Value::String(kind.to_owned()));
        entry.insert("settings".into(), normalized);
        for (key, value) in layer {
            if key != "type" && key != "settings" && !value.is_null() {
                entry.insert(key.clone(), strip_nulls(value.clone()));
            }
        }
        out.push(Value::Object(entry));
    }
    Ok(Value::Array(out))
}

fn strip_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, value)| !value.is_null())
                .map(|(key, value)| (key, strip_nulls(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .filter(|value| !value.is_null())
                .map(strip_nulls)
                .collect(),
        ),
        other => other,
    }
}

fn rename_key(map: &mut Map<String, Value>, from: &str, to: &str) {
    if let Some(value) = map.remove(from) {
        map.entry(to.to_owned()).or_insert(value);
    }
}

fn camelize_known(value: Value) -> Value {
    match value {
        Value::Object(mut map) => {
            for (from, to) in [
                ("max_split", "maxSplit"),
                ("rand_range", "randRange"),
                ("packet_size", "packetSize"),
                ("stun_servers", "stunServers"),
                ("tls_config", "tlsConfig"),
                ("quic_config", "quicConfig"),
                ("extra_poll", "extraPoll"),
                ("remote_ips", "remoteIPs"),
                ("remote_ports", "remotePorts"),
                ("custom_table", "customTable"),
                ("custom_tables", "customTables"),
                ("padding_min", "paddingMin"),
                ("padding_max", "paddingMax"),
                ("textures_value", "texturesValue"),
                ("textures_signature", "texturesSignature"),
                ("bbr_profile", "bbrProfile"),
                ("brutal_up", "brutalUp"),
                ("brutal_down", "brutalDown"),
                ("udp_hop", "udpHop"),
                ("init_stream_receive_window", "initStreamReceiveWindow"),
                ("max_stream_receive_window", "maxStreamReceiveWindow"),
                (
                    "init_connection_receive_window",
                    "initConnectionReceiveWindow",
                ),
                (
                    "max_connection_receive_window",
                    "maxConnectionReceiveWindow",
                ),
                ("max_idle_timeout", "maxIdleTimeout"),
                ("keep_alive_period", "keepAlivePeriod"),
                ("disable_path_mtu_discovery", "disablePathMTUDiscovery"),
                ("max_incoming_streams", "maxIncomingStreams"),
                ("len_limit", "lenLimit"),
                ("label_limit", "labelLimit"),
            ] {
                rename_key(&mut map, from, to);
            }
            Value::Object(
                map.into_iter()
                    .filter(|(_, value)| !value.is_null())
                    .map(|(key, value)| (key, camelize_known(value)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .filter(|value| !value.is_null())
                .map(camelize_known)
                .collect(),
        ),
        other => other,
    }
}

fn normalize_fragment(settings: &Map<String, Value>) -> Result<Value, String> {
    let mut map = settings.clone();
    let mut lengths = map.remove("lengths");
    let legacy_length = map.remove("length");
    if is_missing_list(&lengths)
        && let Some(length) = legacy_length.filter(|value| !value.is_null())
    {
        lengths = Some(Value::Array(vec![length]));
    }
    if let Some(value) = &lengths {
        validate_scalar_list(value, "fragment lengths")?;
    }
    let mut delays = map.remove("delays");
    let legacy_delay = map
        .remove("delay")
        .or_else(|| map.remove("interval"))
        .filter(|value| !value.is_null());
    if is_missing_list(&delays)
        && let Some(delay) = legacy_delay
    {
        delays = Some(Value::Array(vec![delay]));
    }
    if let Some(value) = &delays {
        validate_scalar_list(value, "fragment delays")?;
    }
    let packets = map.remove("packets");
    if let Some(packets) = &packets
        && packets
            .as_str()
            .is_none_or(|value| !value.is_empty() && value != "tlshello" && !is_range_token(value))
    {
        return Err("fragment packets must be tlshello or a numeric range".into());
    }
    let mut out = camelize_known(Value::Object(map));
    let out = out
        .as_object_mut()
        .ok_or_else(|| "fragment settings must be an object".to_owned())?;
    if let Some(packets) = packets {
        out.insert("packets".into(), packets);
    }
    if let Some(lengths) = lengths {
        if let Some(first) = lengths.as_array().and_then(|items| items.first()) {
            out.insert("length".into(), first.clone());
        }
        out.insert("lengths".into(), lengths);
    }
    if let Some(delays) = delays {
        if let Some(first) = delays.as_array().and_then(|items| items.first()) {
            out.insert("delay".into(), first.clone());
        }
        out.insert("delays".into(), delays);
    }
    Ok(Value::Object(out.clone()))
}

fn is_missing_list(value: &Option<Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(_) => false,
    }
}

fn validate_scalar_list(value: &Value, label: &str) -> Result<(), String> {
    let items = value
        .as_array()
        .ok_or_else(|| format!("{label} must be an array"))?;
    for item in items {
        if !(item.is_string() || item.is_u64()) {
            return Err(format!(
                "{label} entries must be strings or non-negative integers"
            ));
        }
    }
    Ok(())
}

fn normalize_header_custom(settings: &Map<String, Value>, tcp: bool) -> Result<Value, String> {
    let mut map = camelize_known(Value::Object(settings.clone()));
    let object = map
        .as_object_mut()
        .ok_or_else(|| "header-custom settings must be an object".to_owned())?;
    if tcp {
        for field in ["clients", "servers", "errors"] {
            if let Some(value) = object.get_mut(field) {
                normalize_header_groups(value, field, true)?;
            }
        }
    } else {
        for field in ["client", "server"] {
            if let Some(value) = object.get_mut(field) {
                normalize_header_groups(value, field, false)?;
            }
        }
    }
    Ok(Value::Object(object.clone()))
}

fn normalize_header_groups(value: &mut Value, field: &str, nested: bool) -> Result<(), String> {
    let groups = value
        .as_array_mut()
        .ok_or_else(|| format!("header-custom {field} must be an array"))?;
    if !nested {
        for (index, item) in groups.iter_mut().enumerate() {
            *item = normalize_header_item(item, field, index, true)?;
        }
        return Ok(());
    }
    for (index, group) in groups.iter_mut().enumerate() {
        let items = group
            .as_array_mut()
            .ok_or_else(|| format!("header-custom {field}.{index} must be an array"))?;
        for (item_index, item) in items.iter_mut().enumerate() {
            *item = normalize_header_item(item, &format!("{field}.{index}"), item_index, false)?;
        }
    }
    Ok(())
}

fn normalize_header_item(
    value: &Value,
    field: &str,
    index: usize,
    drop_delay: bool,
) -> Result<Value, String> {
    let mut item = camelize_known(value.clone());
    let object = item
        .as_object_mut()
        .ok_or_else(|| format!("header-custom {field}.{index} must be an object"))?;
    // UDP header-custom items have no delay field in Xray.
    if drop_delay {
        object.remove("delay");
    }
    if let Some(kind) = object.get("type").cloned() {
        let kind = kind
            .as_str()
            .ok_or_else(|| format!("header-custom {field}.{index}.type must be a string"))?;
        if !matches!(kind, "" | "array" | "str" | "base64" | "hex") {
            return Err(format!(
                "header-custom {field}.{index}.type must be array, str, base64, hex, or empty"
            ));
        }
    }
    if let Some(rand) = object.remove("rand") {
        if !rand.is_null() && !rand.as_str().is_some_and(|text| text.trim().is_empty()) {
            let rand = numeric_value(&rand, &format!("header-custom {field}.{index}.rand"))?;
            if !(0..=i64::from(i32::MAX)).contains(&rand) {
                return Err(format!(
                    "header-custom {field}.{index}.rand must be between 0 and {}",
                    i32::MAX
                ));
            }
            object.insert("rand".into(), json!(rand));
        }
    }
    if let Some(range) = object.get("randRange").cloned() {
        validate_range_string(
            &range,
            &format!("header-custom {field}.{index}.randRange"),
            Some(255),
        )?;
    }
    if let Some(delay) = object.get("delay").cloned() {
        if delay.is_null() || delay.as_str().is_some_and(|text| text.trim().is_empty()) {
            object.remove("delay");
        } else {
            let normalized = if let Some(text) = delay.as_str() {
                if text.chars().all(|ch| ch.is_ascii_digit()) {
                    json!(text.parse::<i64>().map_err(|_| {
                        format!("header-custom {field}.{index}.delay is invalid")
                    })?)
                } else {
                    validate_range_string(
                        &delay,
                        &format!("header-custom {field}.{index}.delay"),
                        Some(i64::from(i32::MAX)),
                    )?;
                    delay
                }
            } else {
                let number =
                    numeric_value(&delay, &format!("header-custom {field}.{index}.delay"))?;
                if number < 0 {
                    return Err(format!(
                        "header-custom {field}.{index}.delay must not be negative"
                    ));
                }
                json!(number)
            };
            object.insert("delay".into(), normalized);
        }
    }
    if let Some(packet) = object.get("packet").cloned() {
        validate_packet(&packet, &format!("header-custom {field}.{index}.packet"))?;
    }
    Ok(item)
}

fn numeric_value(value: &Value, label: &str) -> Result<i64, String> {
    if let Some(number) = value.as_i64() {
        return Ok(number);
    }
    if let Some(text) = value.as_str() {
        let text = text.trim();
        if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_digit()) {
            return text
                .parse::<i64>()
                .map_err(|_| format!("{label} is too large"));
        }
    }
    Err(format!("{label} must be an integer or decimal string"))
}

fn validate_packet(value: &Value, label: &str) -> Result<(), String> {
    match value {
        Value::String(_) => Ok(()),
        Value::Array(items) => {
            for item in items {
                if item.as_u64().is_none_or(|byte| byte > 255) {
                    return Err(format!("{label} array entries must be bytes"));
                }
            }
            Ok(())
        }
        _ => Err(format!("{label} must be a string or byte array")),
    }
}

fn validate_range_string(value: &Value, label: &str, maximum: Option<i64>) -> Result<(), String> {
    let text = if let Some(text) = value.as_str() {
        text.trim().to_owned()
    } else if let Some(number) = value.as_i64() {
        number.to_string()
    } else {
        return Err(format!("{label} must be an integer or range"));
    };
    let parts: Vec<&str> = text.split('-').collect();
    if parts.is_empty()
        || parts.len() > 2
        || parts.iter().any(|part| {
            part.is_empty() || part.len() > 16 || !part.chars().all(|ch| ch.is_ascii_digit())
        })
    {
        return Err(format!("{label} must be an integer or range like 5-10"));
    }
    let low = parts[0]
        .parse::<i64>()
        .map_err(|_| format!("{label} is too large"))?;
    let high = parts[parts.len() - 1]
        .parse::<i64>()
        .map_err(|_| format!("{label} is too large"))?;
    if low > high {
        return Err(format!("{label} has a lower bound above the upper bound"));
    }
    if let Some(maximum) = maximum
        && high > maximum
    {
        return Err(format!("{label} is above the maximum of {maximum}"));
    }
    Ok(())
}

fn is_range_token(text: &str) -> bool {
    let text = text.trim();
    !text.is_empty() && text.len() <= 16 && text.chars().all(|ch| ch.is_ascii_digit() || ch == '-')
}

fn normalize_noise(settings: &Map<String, Value>) -> Result<Value, String> {
    let mut out = Map::new();
    for (key, value) in settings {
        if value.is_null() {
            continue;
        }
        match key.as_str() {
            "noise" => {
                let items = value
                    .as_array()
                    .ok_or_else(|| "noise.noise must be an array".to_owned())?;
                let mut normalized = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    normalized.push(normalize_noise_item(item, index)?);
                }
                out.insert("noise".into(), Value::Array(normalized));
            }
            "reset" => {
                if !(value.is_string() || value.is_number()) {
                    return Err("noise.reset must be a string or integer".into());
                }
                out.insert("reset".into(), value.clone());
            }
            other => {
                out.insert(other.to_owned(), camelize_known(value.clone()));
            }
        }
    }
    Ok(Value::Object(out))
}

fn normalize_noise_item(value: &Value, index: usize) -> Result<Value, String> {
    let mut item = camelize_known(value.clone());
    let object = item
        .as_object_mut()
        .ok_or_else(|| format!("noise item {index} must be an object"))?;
    if let Some(kind) = object.get("type").cloned() {
        let kind = kind
            .as_str()
            .ok_or_else(|| format!("noise item {index}.type must be a string"))?;
        if !matches!(kind, "" | "array" | "str" | "base64" | "hex" | "exp") {
            return Err(format!("noise item {index}.type is invalid"));
        }
        if kind == "exp"
            && object
                .get("packet")
                .and_then(Value::as_str)
                .is_none_or(|packet| packet.trim().is_empty())
        {
            return Err("exp noise needs a non-empty packet template string".into());
        }
    }
    if let Some(packet) = object.get("packet").cloned() {
        validate_packet(&packet, &format!("noise item {index}.packet"))?;
    }
    Ok(item)
}

fn normalize_xdns(settings: &Map<String, Value>) -> Result<Value, String> {
    let mut map = camelize_known(Value::Object(settings.clone()))
        .as_object()
        .cloned()
        .unwrap_or_default();
    if let Some(domains) = map.remove("domains") {
        let items = domains
            .as_array()
            .ok_or_else(|| "xdns.domains must be an array".to_owned())?;
        let mut normalized = Vec::with_capacity(items.len());
        for item in items {
            let value = if let Some(name) = item.as_str() {
                json!({"names": [name]})
            } else {
                let object = item
                    .as_object()
                    .ok_or_else(|| "xdns domains entries must be strings or objects".to_owned())?;
                let mut domain = camelize_known(Value::Object(object.clone()));
                if let Some(names) = domain.as_object().and_then(|map| map.get("names"))
                    && !names
                        .as_array()
                        .is_some_and(|items| items.iter().all(Value::is_string))
                {
                    return Err("xdns domain names must be strings".into());
                }
                domain
            };
            normalized.push(value);
        }
        map.insert("domains".into(), Value::Array(normalized));
    }
    if let Some(resolvers) = map.remove("resolvers") {
        let items = resolvers
            .as_array()
            .ok_or_else(|| "xdns.resolvers must be an array".to_owned())?;
        let mut normalized = Vec::with_capacity(items.len());
        for item in items {
            let mut value = if let Some(addr) = item.as_str() {
                json!({"addrs": [addr]})
            } else {
                let object = item.as_object().ok_or_else(|| {
                    "xdns resolvers entries must be strings or objects".to_owned()
                })?;
                camelize_known(Value::Object(object.clone()))
            };
            let object = value
                .as_object_mut()
                .ok_or_else(|| "xdns resolver must be an object".to_owned())?;
            if let Some(addrs) = object.get("addrs")
                && !addrs
                    .as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string))
            {
                return Err("xdns resolver addrs must be strings".into());
            }
            if let Some(worker) = object.get("worker")
                && worker.as_i64().is_none_or(|value| value < 0)
            {
                return Err("xdns resolver worker must be a non-negative integer".into());
            }
            let needs_tls = object
                .get("addrs")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|addr| {
                        addr.as_str()
                            .is_some_and(|addr| addr.starts_with("https://"))
                    })
                });
            if needs_tls && !object.contains_key("tlsConfig") {
                object.insert("tlsConfig".into(), json!({}));
            }
            normalized.push(value);
        }
        map.insert("resolvers".into(), Value::Array(normalized));
    }
    if let Some(extra) = map.get("extraPoll")
        && extra.as_i64().is_none_or(|value| !(0..=3).contains(&value))
    {
        return Err("xdns.extraPoll must be between 0 and 3".into());
    }
    Ok(Value::Object(map))
}

fn normalize_xicmp(settings: &Map<String, Value>) -> Result<Value, String> {
    let mut map = camelize_known(Value::Object(settings.clone()))
        .as_object()
        .cloned()
        .unwrap_or_default();
    for key in ["listenIp", "listen_ip", "id"] {
        map.remove(key);
    }
    if let Some(dgram) = map.get("dgram")
        && !dgram.is_boolean()
    {
        return Err("xicmp.dgram must be boolean".into());
    }
    if let Some(ips) = map.get("ips") {
        let items = ips
            .as_array()
            .ok_or_else(|| "xicmp.ips must be an array".to_owned())?;
        for item in items {
            let Some(ip) = item.as_str() else {
                return Err("xicmp.ips entries must be IP addresses".into());
            };
            ip.parse::<std::net::IpAddr>()
                .map_err(|_| "xicmp.ips entries must be IP addresses".to_owned())?;
        }
    }
    Ok(Value::Object(map))
}

fn normalize_udphop(settings: &Map<String, Value>) -> Result<Value, String> {
    let mut map = camelize_known(Value::Object(settings.clone()))
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mode = map
        .remove("mode")
        .and_then(|value| {
            if let Some(number) = value.as_i64() {
                Some(number.to_string())
            } else {
                value.as_str().map(str::trim).map(str::to_owned)
            }
        })
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "udphop needs settings with a mode".to_owned())?;
    if !mode.split(',').all(|part| {
        matches!(
            part.trim().to_ascii_lowercase().as_str(),
            "intervallocal" | "intervalremote" | "perconnremote"
        )
    }) {
        return Err("udphop mode is invalid".into());
    }
    map.insert("mode".into(), Value::String(mode));
    if let Some(interval) = map.get("interval").cloned() {
        let normalized = if let Some(number) = interval.as_i64() {
            json!(number.to_string())
        } else {
            interval
        };
        validate_range_string(&normalized, "udphop.interval", Some(i64::from(i32::MAX)))?;
        let text = normalized.as_str().unwrap_or_default();
        let low = text
            .split('-')
            .next()
            .and_then(|part| part.parse::<i64>().ok())
            .unwrap_or_default();
        if low < 5 {
            return Err("udphop interval must be at least 5 seconds".into());
        }
        map.insert("interval".into(), normalized);
    }
    if let Some(ips) = map.get("remoteIPs").cloned() {
        let normalized = normalize_remote_ips(&ips)?;
        if let Some(normalized) = normalized {
            map.insert("remoteIPs".into(), normalized);
        } else {
            map.remove("remoteIPs");
        }
    }
    if let Some(ports) = map.get("remotePorts").cloned() {
        let normalized = normalize_remote_ports(&ports)?;
        if let Some(normalized) = normalized {
            map.insert("remotePorts".into(), Value::String(normalized));
        } else {
            map.remove("remotePorts");
        }
    }
    Ok(Value::Object(map))
}

fn normalize_remote_ips(value: &Value) -> Result<Option<Value>, String> {
    let items = match value {
        Value::Null => return Ok(None),
        Value::Array(items) => items,
        _ => return Err("udphop.remoteIPs must be an array".into()),
    };
    let mut out = Vec::new();
    for item in items {
        let Some(text) = item.as_str() else {
            return Err("udphop.remoteIPs entries must be IPs or CIDRs".into());
        };
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        validate_ip_or_cidr(text)?;
        out.push(Value::String(text.to_owned()));
    }
    Ok((!out.is_empty()).then_some(Value::Array(out)))
}

fn validate_ip_or_cidr(text: &str) -> Result<(), String> {
    let Some((host, prefix)) = text.split_once('/') else {
        text.parse::<std::net::IpAddr>()
            .map_err(|_| "udphop.remoteIPs entries must be IPs or CIDRs".to_owned())?;
        return Ok(());
    };
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        let bits = prefix
            .parse::<u8>()
            .map_err(|_| "udphop.remoteIPs prefix is invalid".to_owned())?;
        if bits > 32 {
            return Err("udphop.remoteIPs prefix is invalid".into());
        }
        return Ok(());
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        let bits = prefix
            .parse::<u8>()
            .map_err(|_| "udphop.remoteIPs prefix is invalid".to_owned())?;
        if bits > 128 {
            return Err("udphop.remoteIPs prefix is invalid".into());
        }
        return Ok(());
    }
    Err("udphop.remoteIPs entries must be IPs or CIDRs".into())
}

fn normalize_remote_ports(value: &Value) -> Result<Option<String>, String> {
    let text = match value {
        Value::Null => return Ok(None),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => {
            let mut parts = Vec::new();
            for item in items {
                if let Some(port) = item.as_u64() {
                    parts.push(port.to_string());
                } else if let Some(port) = item.as_str() {
                    let port = port.trim();
                    if !port.is_empty() {
                        parts.push(port.to_owned());
                    }
                } else {
                    return Err("udphop.remotePorts entries must be ports".into());
                }
            }
            parts.join(",")
        }
        Value::String(text) => text
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(","),
        _ => return Err("udphop.remotePorts must be a port list".into()),
    };
    if text.is_empty() {
        return Ok(None);
    }
    for part in text.split(',') {
        let bounds: Vec<&str> = part.split('-').collect();
        if bounds.is_empty() || bounds.len() > 2 {
            return Err("udphop.remotePorts must be ports or ascending ranges".into());
        }
        let mut numbers = Vec::new();
        for bound in bounds {
            let port = bound
                .parse::<u32>()
                .map_err(|_| "udphop.remotePorts must be ports or ascending ranges".to_owned())?;
            if !(1..=65535).contains(&port) {
                return Err("udphop.remotePorts must be ports or ascending ranges".into());
            }
            numbers.push(port);
        }
        if numbers.len() == 2 && numbers[0] > numbers[1] {
            return Err("udphop.remotePorts must be ports or ascending ranges".into());
        }
    }
    Ok(Some(text))
}

fn normalize_quic_params(value: &Value) -> Result<Value, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "finalmask.quicParams must be an object".to_owned())?;
    let normalized = camelize_known(Value::Object(object.clone()));
    if let Some(congestion) = normalized.get("congestion").and_then(Value::as_str)
        && !matches!(congestion, "reno" | "bbr" | "brutal" | "force-brutal")
    {
        return Err("quicParams.congestion is invalid".into());
    }
    Ok(normalized)
}

fn validate_udphop_layers(root: &Map<String, Value>) -> Result<(), String> {
    let Some(layers) = root.get("udp").and_then(Value::as_array) else {
        return Ok(());
    };
    let types: Vec<String> = layers
        .iter()
        .filter_map(|layer| layer.get("type").and_then(Value::as_str))
        .map(|kind| kind.to_ascii_lowercase())
        .collect();
    if !types.iter().any(|kind| kind == "udphop") {
        return Ok(());
    }
    if types.iter().any(|kind| kind == "xicmp") {
        return Err("udphop cannot be combined with xicmp".into());
    }
    if types
        .iter()
        .filter(|kind| kind.as_str() == "udphop")
        .count()
        != 1
        || types.last().map(String::as_str) != Some("udphop")
    {
        return Err("udphop must be the last UDP layer and appear once".into());
    }
    let last = layers.last().and_then(Value::as_object);
    let mode = last
        .and_then(|layer| layer.get("settings"))
        .and_then(Value::as_object)
        .and_then(|settings| settings.get("mode"))
        .and_then(Value::as_str);
    if mode.is_none_or(|mode| mode.trim().is_empty()) {
        return Err("udphop needs settings with a mode".into());
    }
    Ok(())
}

/// Parse legacy Xray fragment/noise dialer settings from inbound settings.
///
/// Accepts both `fragment`/`noise` and PasarGuard's `fragment_settings`/
/// `noise_settings` wrappers. Returns `(fragment, noises)` normalized for a
/// freedom dialer outbound.
pub fn legacy_dialer(settings: &Value) -> Result<(Option<Value>, Option<Value>), String> {
    let fragment = settings
        .get("fragment")
        .or_else(|| settings.get("fragment_settings"));
    let fragment = match fragment {
        None | Some(Value::Null) => None,
        Some(value) => parse_legacy_fragment(value)?,
    };
    let noise = settings
        .get("noise")
        .or_else(|| settings.get("noise_settings"));
    let noises = match noise {
        None | Some(Value::Null) => None,
        Some(value) => parse_legacy_noise(value)?,
    };
    Ok((fragment, noises))
}

fn parse_legacy_fragment(value: &Value) -> Result<Option<Value>, String> {
    let source = match value {
        Value::Object(map) => map
            .get("xray")
            .filter(|nested| !nested.is_null())
            .unwrap_or(value),
        Value::Null => return Ok(None),
        _ => return Err("fragment settings must be an object".into()),
    };
    let Some(object) = source.as_object() else {
        return Err("fragment settings must be an object".into());
    };
    if object.is_empty() {
        return Ok(None);
    }
    let mut out = Map::new();
    let packets = object
        .get("packets")
        .ok_or_else(|| "fragment needs packets".to_owned())?;
    let packets = string_or_number(packets, "fragment.packets")?;
    if packets != "tlshello" && !is_range_token(&packets) {
        return Err("fragment.packets must be tlshello or a numeric range".into());
    }
    out.insert("packets".into(), Value::String(packets));
    for (field, aliases) in [
        ("length", vec!["length"]),
        ("interval", vec!["interval", "delay"]),
    ] {
        let raw = aliases
            .iter()
            .find_map(|alias| object.get(*alias))
            .ok_or_else(|| format!("fragment needs {field}"))?;
        let text = string_or_number(raw, &format!("fragment.{field}"))?;
        validate_range_string(
            &Value::String(text.clone()),
            &format!("fragment.{field}"),
            None,
        )?;
        out.insert(field.into(), Value::String(text));
    }
    if let Some(max_split) = object.get("maxSplit").or_else(|| object.get("max_split")) {
        if !max_split.is_null() {
            out.insert("maxSplit".into(), max_split.clone());
        }
    }
    Ok(Some(Value::Object(out)))
}

fn string_or_number(value: &Value, label: &str) -> Result<String, String> {
    if let Some(text) = value.as_str() {
        return Ok(text.trim().to_owned());
    }
    if let Some(number) = value.as_i64() {
        return Ok(number.to_string());
    }
    Err(format!("{label} must be a string"))
}

fn parse_legacy_noise(value: &Value) -> Result<Option<Value>, String> {
    let source = match value {
        Value::Array(items) => items.clone(),
        Value::Object(map) => match map.get("xray") {
            Some(Value::Array(items)) => items.clone(),
            Some(Value::Null) | None => return Ok(None),
            _ => return Err("noise.xray must be an array".into()),
        },
        Value::Null => return Ok(None),
        _ => return Err("noise settings must be an object or array".into()),
    };
    if source.is_empty() {
        return Ok(None);
    }
    let mut items = Vec::with_capacity(source.len());
    for (index, item) in source.iter().enumerate() {
        let object = item
            .as_object()
            .ok_or_else(|| format!("noise item {index} must be an object"))?;
        let mut out = strip_nulls(Value::Object(object.clone()));
        let out = out
            .as_object_mut()
            .ok_or_else(|| format!("noise item {index} must be an object"))?;
        if let Some(apply) = out.remove("apply_to") {
            out.insert("applyTo".into(), apply);
        }
        let kind = out.get("type").and_then(Value::as_str).unwrap_or_default();
        if !matches!(kind, "" | "rand" | "str" | "base64" | "hex") {
            return Err(format!("noise item {index}.type is invalid"));
        }
        let apply_to = out.get("applyTo").and_then(Value::as_str).unwrap_or("ip");
        if !matches!(apply_to, "ip" | "ipv4" | "ipv6") {
            return Err(format!(
                "noise item {index}.apply_to must be ip, ipv4, or ipv6"
            ));
        }
        out.entry("applyTo".to_owned())
            .or_insert_with(|| Value::String("ip".into()));
        if let Some(packet) = out.get("packet").cloned() {
            validate_packet(&packet, &format!("noise item {index}.packet"))?;
        }
        items.push(Value::Object(out.clone()));
    }
    Ok(Some(Value::Array(items)))
}

/// Build the freedom dialer outbound used by legacy fragment/noise settings.
pub fn dialer_outbound(fragment: Option<&Value>, noises: Option<&Value>) -> Option<Value> {
    if fragment.is_none() && noises.is_none() {
        return None;
    }
    let mut settings = Map::new();
    if let Some(fragment) = fragment {
        settings.insert("fragment".into(), fragment.clone());
    }
    if let Some(noises) = noises {
        settings.insert("noises".into(), noises.clone());
    }
    Some(json!({
        "tag": "dialer",
        "protocol": "freedom",
        "settings": Value::Object(settings)
    }))
}

/// Link `fragment=` parameter used by Xray clients for legacy fragment settings.
pub fn legacy_fragment_link(fragment: Option<&Value>) -> Option<String> {
    let fragment = fragment?.as_object()?;
    let length = fragment.get("length")?.as_str()?;
    let interval = fragment.get("interval")?.as_str()?;
    let packets = fragment.get("packets")?.as_str()?;
    Some(format!("{length},{interval},{packets}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_fragment_fields_and_aliases() {
        let mask = json!({
            "tcp": [{
                "type": "fragment",
                "settings": {
                    "packets": "tlshello",
                    "lengths": ["100-200", "200-300"],
                    "delays": ["10-20"],
                    "max_split": "3-6"
                }
            }]
        });
        let result = normalize(&mask).unwrap();
        let settings = &result["tcp"][0]["settings"];
        assert_eq!(settings["length"], "100-200");
        assert_eq!(settings["delay"], "10-20");
        assert_eq!(settings["lengths"][1], "200-300");
        assert_eq!(settings["maxSplit"], "3-6");
        assert!(settings.get("max_split").is_none());
    }

    #[test]
    fn normalizes_xdns_xicmp_and_udphop() {
        let xdns = normalize(&json!({
            "udp": [{"type": "xdns", "settings": {
                "domains": ["t.example.com"],
                "resolvers": [
                    {"addrs": ["https://dns.example/dns-query"], "worker": 8},
                    "udp://1.1.1.1"
                ]
            }}]
        }))
        .unwrap();
        let settings = &xdns["udp"][0]["settings"];
        assert_eq!(settings["domains"][0]["names"][0], "t.example.com");
        assert_eq!(settings["resolvers"][0]["tlsConfig"], json!({}));
        assert_eq!(settings["resolvers"][1]["addrs"][0], "udp://1.1.1.1");

        let xicmp = normalize(&json!({
            "udp": [{"type": "xicmp", "settings": {
                "dgram": true, "ips": ["192.0.2.1", "2001:db8::1"], "listenIp": "0.0.0.0"
            }}]
        }))
        .unwrap();
        assert_eq!(
            xicmp["udp"][0]["settings"],
            json!({"dgram": true, "ips": ["192.0.2.1", "2001:db8::1"]})
        );

        let hop = normalize(&json!({
            "udp": [{"type": "udphop", "settings": {
                "mode": "intervalRemote",
                "interval": 10,
                "remote_ips": ["203.0.113.0/24"],
                "remote_ports": [20000, "20010-20020"]
            }}]
        }))
        .unwrap();
        assert_eq!(hop["udp"][0]["settings"]["remoteIPs"][0], "203.0.113.0/24");
        assert_eq!(
            hop["udp"][0]["settings"]["remotePorts"],
            "20000,20010-20020"
        );
        assert_eq!(hop["udp"][0]["settings"]["interval"], "10");
    }

    #[test]
    fn rejects_invalid_finalmask_values() {
        assert!(
            normalize(&json!({"udp": [{"type": "xicmp", "settings": {"ips": ["example.com"]}}]}))
                .is_err()
        );
        assert!(normalize(&json!({"udp": [{"type": "noise", "settings": {"noise": [{"type": "exp", "packet": ""}]}}]})).is_err());
        assert!(normalize(&json!({"udp": [{"type": "header-custom", "settings": {"client": [{"type": "exp", "packet": "<t>"}]}}]})).is_err());
        assert!(normalize(&json!({"tcp": [{"type": "fragment", "settings": {}}], "udp": [{"type": "udphop", "settings": {"mode": "intervalRemote"}}, {"type": "noise"}]})).is_err());
        assert!(normalize(&json!({"udp": [{"type": "xicmp", "settings": {}}, {"type": "udphop", "settings": {"mode": "intervalRemote"}}]})).is_err());
    }

    #[test]
    fn normalizes_header_custom_items_like_xray() {
        let mask = normalize(&json!({
            "udp": [{
                "type": "header-custom",
                "settings": {
                    "client": [{"type": "array", "rand": "32", "delay": "5-10", "randRange": "32"}],
                    "server": [{"type": "array", "rand": "", "packet": "abc"}]
                }
            }],
            "tcp": [{
                "type": "header-custom",
                "settings": {
                    "clients": [[{"type": "array", "rand": "7", "delay": "10", "randRange": "1-9"}]],
                    "servers": [[{"type": "array", "delay": "5-10", "rand_range": "0-255"}]]
                }
            }]
        }))
        .unwrap();
        assert_eq!(
            mask["udp"][0]["settings"]["client"][0],
            json!({"type": "array", "rand": 32, "randRange": "32"})
        );
        assert_eq!(
            mask["udp"][0]["settings"]["server"][0],
            json!({"type": "array", "packet": "abc"})
        );
        assert_eq!(
            mask["tcp"][0]["settings"]["clients"][0][0],
            json!({"type": "array", "rand": 7, "delay": 10, "randRange": "1-9"})
        );
        assert_eq!(
            mask["tcp"][0]["settings"]["servers"][0][0],
            json!({"type": "array", "delay": "5-10", "randRange": "0-255"})
        );
    }

    #[test]
    fn strips_server_only_filter_layers_for_clients() {
        let mask = normalize(&json!({
            "tcp": [
                {"type": "filter", "settings": {"allowedSourceIPs": ["10.0.0.0/8"]}},
                {"type": "fragment", "settings": {"packets": "tlshello", "lengths": ["100-200"], "delays": ["10-20"]}}
            ],
            "udp": [{"type": "Filter", "settings": {"blockedSourceIPs": ["192.0.2.0/24"]}}],
            "quicParams": {"congestion": "bbr"}
        }))
        .unwrap();
        let client = client_view(&mask).unwrap();
        assert_eq!(client["tcp"].as_array().unwrap().len(), 1);
        assert_eq!(client["tcp"][0]["type"], "fragment");
        assert!(client.get("udp").is_none());
        assert_eq!(client["quicParams"]["congestion"], "bbr");
        let only_filter = normalize(&json!({
            "tcp": [{"type": "filter", "settings": {}}],
            "udp": [{"type": "filter", "settings": {}}]
        }))
        .unwrap();
        assert!(client_view(&only_filter).is_none());
    }

    #[test]
    fn normalizes_legacy_fragment_and_noise() {
        let settings = json!({
            "fragment_settings": {"xray": {
                "packets": "tlshello", "length": "100-200", "interval": "10-20", "maxSplit": "3-6"
            }},
            "noise_settings": {"xray": [{
                "type": "rand", "packet": "10-20", "delay": "1-2", "apply_to": "ip"
            }]}
        });
        let (fragment, noises) = legacy_dialer(&settings).unwrap();
        assert_eq!(
            legacy_fragment_link(fragment.as_ref()).as_deref(),
            Some("100-200,10-20,tlshello")
        );
        assert_eq!(noises.unwrap()[0]["applyTo"], "ip");
        assert!(dialer_outbound(fragment.as_ref(), noises.as_ref()).is_some());
    }
}
