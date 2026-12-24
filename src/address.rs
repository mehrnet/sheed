//! Small shared networking helpers.

/// Move a client address from an inbound's base /24 into a group's /24.
///
/// Returns `allowed` unchanged when it is not an IPv4 `/prefix` inside the
/// base /24 or when the group is outside the base /24.
pub(crate) fn remap_allowed_ips(allowed: &str, base: &str, group: &str) -> String {
    let Some((allowed_ip, prefix)) = allowed.split_once('/') else {
        return allowed.to_owned();
    };
    let Ok(allowed_ip) = allowed_ip.parse::<std::net::Ipv4Addr>() else {
        return allowed.to_owned();
    };
    let Ok(base_ip) = base
        .split('/')
        .next()
        .unwrap_or(base)
        .parse::<std::net::Ipv4Addr>()
    else {
        return allowed.to_owned();
    };
    let Ok(group_ip) = group
        .split('/')
        .next()
        .unwrap_or(group)
        .parse::<std::net::Ipv4Addr>()
    else {
        return allowed.to_owned();
    };
    let base = base_ip.octets();
    let group = group_ip.octets();
    let host = allowed_ip.octets();
    if group[0] != base[0] || group[1] != base[1] {
        return allowed.to_owned();
    }
    format!(
        "{}.{}.{}.{}/{}",
        group[0], group[1], group[2], host[3], prefix
    )
}

#[cfg(test)]
mod tests {
    use super::remap_allowed_ips;

    #[test]
    fn remaps_only_addresses_inside_the_same_base_site() {
        assert_eq!(
            remap_allowed_ips("10.66.0.9/32", "10.66.0.1/24", "10.66.5.1/24"),
            "10.66.5.9/32"
        );
        assert_eq!(
            remap_allowed_ips("10.66.0.9/32", "10.66.0.1/24", "10.67.5.1/24"),
            "10.66.0.9/32"
        );
        assert_eq!(
            remap_allowed_ips("not-an-ip", "10.66.0.1/24", "10.66.5.1/24"),
            "not-an-ip"
        );
        assert_eq!(
            remap_allowed_ips("10.66.0.9/32", "invalid", "10.66.5.1/24"),
            "10.66.0.9/32"
        );
    }
}
