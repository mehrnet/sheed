//! Helpers for per-package subscription payloads and filenames.

use sheed_store::{NodeSummary, PackageRecord, SubscriptionAccess};

pub(crate) fn restrict_access(
    access: &SubscriptionAccess,
    package: &PackageRecord,
) -> SubscriptionAccess {
    let mut restricted = access.clone();
    restricted
        .packages
        .retain(|candidate| candidate.package_id == package.package_id);
    restricted.inbound_ids = package.inbound_ids.clone();
    restricted.outbound_ids = package.outbound_ids.clone();
    restricted
}

fn filename_slug(value: &str) -> String {
    let mut slug = String::new();
    let mut separator = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            if separator && !slug.is_empty() {
                slug.push('-');
            }
            slug.push(ch.to_ascii_lowercase());
            separator = false;
        } else {
            separator = true;
        }
    }
    slug
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn subscription_filename(
    user_name: Option<&str>,
    user_id: u64,
    package_name: &str,
    package_id: &str,
    protocol: &str,
    node_filter: Option<&str>,
    nodes: &[NodeSummary],
    extension: &str,
) -> String {
    let location = node_filter
        .and_then(|id| nodes.iter().find(|node| node.id.to_string() == id))
        .and_then(|node| node.display_name.as_deref())
        .unwrap_or("global");
    let parts = [
        filename_slug(user_name.unwrap_or("user")),
        user_id.to_string(),
        filename_slug(package_name),
        package_id
            .chars()
            .take(8)
            .collect::<String>()
            .to_ascii_lowercase(),
        filename_slug(protocol),
        filename_slug(location),
    ];
    let mut stem: Vec<String> = parts.into_iter().filter(|part| !part.is_empty()).collect();
    if stem.is_empty() {
        stem.push("sheed".to_owned());
    }
    format!("{}.{}", stem.join("-"), extension)
}
