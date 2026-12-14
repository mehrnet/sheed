//! Helpers for subscription payload filenames.

use crate::store::NodeSummary;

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
    subscription_label: &str,
    token: &str,
    protocol: &str,
    node_filter: Option<&str>,
    nodes: &[NodeSummary],
    extension: &str,
) -> String {
    let location = node_filter
        .and_then(|id| nodes.iter().find(|node| node.id.to_string() == id))
        .and_then(|node| node.display_name.as_deref())
        .unwrap_or("global");
    let token_prefix: String = token
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    let parts = [
        filename_slug(user_name.unwrap_or("user")),
        user_id.to_string(),
        filename_slug(subscription_label),
        token_prefix,
        filename_slug(protocol),
        filename_slug(location),
    ];
    let mut stem: Vec<String> = parts.into_iter().filter(|part| !part.is_empty()).collect();
    if stem.is_empty() {
        stem.push("sheed".to_owned());
    }
    format!("{}.{}", stem.join("-"), extension)
}
