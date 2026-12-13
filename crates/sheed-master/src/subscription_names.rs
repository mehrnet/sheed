//! Display names for subscription links and Xray profiles.
//!
//! Names are built from the egress and node country flags, the package/plan
//! name, and the node city. Duplicate names receive Unicode superscripts so a
//! client can distinguish otherwise identical entries. Config filenames are
//! intentionally not derived from these names.

use std::collections::BTreeMap;

use sheed_store::{NodeSummary, OutboundRecord, SubscriptionAccess};

/// `🇮🇷🇩🇪` for an IR egress and a DE node, or a single flag when they match.
pub fn country_flags(egress: Option<&str>, node: Option<&str>) -> String {
    let mut flags = String::new();
    let mut seen = Vec::new();
    for code in [egress, node].into_iter().flatten() {
        let code = code.trim().to_ascii_uppercase();
        if code.len() != 2 || !code.chars().all(|ch| ch.is_ascii_alphabetic()) {
            continue;
        }
        if seen.contains(&code) {
            continue;
        }
        seen.push(code.clone());
        for ch in code.chars() {
            flags.push(char::from_u32(0x1F1E6 + (ch as u32 - 'A' as u32)).unwrap_or(ch));
        }
    }
    flags
}

/// City portion of a node display name such as `Germany · Frankfurt`.
pub fn city_name(node: &NodeSummary) -> String {
    node.display_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.rsplit('·').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            node.country_name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| node.address.clone())
        .unwrap_or_else(|| "global".to_owned())
}

pub fn plan_name(access: &SubscriptionAccess) -> Option<String> {
    access
        .packages
        .iter()
        .find(|package| !package.revoked)
        .or_else(|| access.packages.first())
        .map(|package| package.name.clone())
        .filter(|name| !name.trim().is_empty())
}

pub fn base_name(flags: &str, plan: Option<&str>, city: &str) -> String {
    let mut name = String::new();
    if !flags.is_empty() {
        name.push_str(flags);
        name.push(' ');
    }
    if let Some(plan) = plan.map(str::trim).filter(|plan| !plan.is_empty()) {
        name.push('[');
        name.push_str(plan);
        name.push_str("] ");
    }
    name.push_str(city.trim());
    name
}

/// Add `¹`, `²`, … only to names that occur more than once.
pub fn number_names(names: Vec<String>) -> Vec<String> {
    let mut totals: BTreeMap<String, usize> = BTreeMap::new();
    for name in &names {
        *totals.entry(name.clone()).or_default() += 1;
    }
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    names
        .into_iter()
        .map(|name| {
            if totals.get(&name).copied().unwrap_or(0) <= 1 {
                return name;
            }
            let count = seen.entry(name.clone()).or_default();
            *count += 1;
            format!("{name}{}", superscript(*count))
        })
        .collect()
}

pub fn outbound_country<'a>(
    outbounds: &'a [OutboundRecord],
    outbound_id: Option<&str>,
) -> Option<&'a str> {
    let outbound_id = outbound_id?;
    outbounds
        .iter()
        .find(|outbound| outbound.id == outbound_id)
        .and_then(|outbound| outbound.settings.get("country"))
        .and_then(serde_json::Value::as_str)
}

fn superscript(value: usize) -> String {
    value
        .to_string()
        .chars()
        .map(|ch| match ch {
            '0' => '⁰',
            '1' => '¹',
            '2' => '²',
            '3' => '³',
            '4' => '⁴',
            '5' => '⁵',
            '6' => '⁶',
            '7' => '⁷',
            '8' => '⁸',
            '9' => '⁹',
            other => other,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_follow_egress_then_node_and_deduplicate() {
        assert_eq!(country_flags(Some("IR"), Some("DE")), "🇮🇷🇩🇪");
        assert_eq!(country_flags(Some("DE"), Some("DE")), "🇩🇪");
        assert_eq!(country_flags(None, Some("DE")), "🇩🇪");
        assert_eq!(country_flags(Some("IR"), None), "🇮🇷");
    }

    #[test]
    fn duplicate_names_get_superscripts() {
        assert_eq!(
            number_names(vec![
                "🇩🇪 [Eco] Frankfurt".into(),
                "🇮🇷🇩🇪 [Pro] Frankfurt".into(),
                "🇮🇷🇩🇪 [Pro] Frankfurt".into(),
            ]),
            vec![
                "🇩🇪 [Eco] Frankfurt",
                "🇮🇷🇩🇪 [Pro] Frankfurt¹",
                "🇮🇷🇩🇪 [Pro] Frankfurt²",
            ]
        );
    }
}
