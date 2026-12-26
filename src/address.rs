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

/// Move a bare or CIDR IPv4 host into a group's /24 while preserving the host
/// suffix. `base` also accepts an OpenVPN `network netmask` server string.
pub(crate) fn remap_ipv4_host(host: &str, base: &str, group: &str) -> String {
    let Ok(host_ip) = host.parse::<std::net::Ipv4Addr>() else {
        return host.to_owned();
    };
    let Some(base_network) = base.split_whitespace().next() else {
        return host.to_owned();
    };
    let Ok(base_ip) = base_network.parse::<std::net::Ipv4Addr>() else {
        return host.to_owned();
    };
    let Ok(group_ip) = group
        .split('/')
        .next()
        .unwrap_or(group)
        .parse::<std::net::Ipv4Addr>()
    else {
        return host.to_owned();
    };
    let base = base_ip.octets();
    let group = group_ip.octets();
    let host_octets = host_ip.octets();
    if group[0] != base[0] || group[1] != base[1] {
        return host.to_owned();
    }
    format!("{}.{}.{}.{}", group[0], group[1], group[2], host_octets[3])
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

#[cfg(test)]
mod host_tests {
    use super::remap_ipv4_host;

    #[test]
    fn remaps_bare_and_server_style_bases() {
        assert_eq!(
            remap_ipv4_host("10.8.0.2", "10.8.0.0 255.255.255.0", "10.8.4.0/24"),
            "10.8.4.2"
        );
        assert_eq!(
            remap_ipv4_host("10.8.0.2", "10.9.0.0 255.255.255.0", "10.8.4.0/24"),
            "10.8.0.2"
        );
        assert_eq!(
            remap_ipv4_host("not-an-ip", "10.8.0.0", "10.8.4.0/24"),
            "not-an-ip"
        );
    }
}
