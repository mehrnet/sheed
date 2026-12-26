//! Shared key and address validation for WireGuard-family settings.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;

/// Validate base64 encoding of a 32-byte WireGuard key.
pub(crate) fn wireguard_key(value: &str, label: &str) -> Result<(), String> {
    if value.chars().any(char::is_control) {
        return Err(format!("{label} must not contain control characters"));
    }
    let decoded = BASE64
        .decode(value.trim())
        .map_err(|_| format!("{label} must be base64 of 32 bytes"))?;
    if decoded.len() != 32 {
        return Err(format!("{label} must be base64 of 32 bytes"));
    }
    Ok(())
}

/// Validate one or more comma-separated IP CIDR values.
pub(crate) fn wireguard_cidrs(value: &str, label: &str, allow_list: bool) -> Result<(), String> {
    let mut parts = value.split(',').map(str::trim);
    let first = parts.next().unwrap_or_default();
    if first.is_empty() || (!allow_list && parts.clone().next().is_some()) {
        return Err(format!("{label} must be a valid IP CIDR"));
    }
    for part in std::iter::once(first).chain(parts) {
        let (address, prefix) = part
            .split_once('/')
            .ok_or_else(|| format!("{label} must be a valid IP CIDR"))?;
        let address: std::net::IpAddr = address
            .parse()
            .map_err(|_| format!("{label} must be a valid IP CIDR"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("{label} has an invalid CIDR prefix"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("{label} has an invalid CIDR prefix"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(fill: u8) -> String {
        BASE64.encode([fill; 32])
    }

    #[test]
    fn accepts_only_32_byte_base64_keys() {
        assert!(wireguard_key(&key(7), "key").is_ok());
        assert!(wireguard_key(&format!(" {} ", key(7)), "key").is_ok());
        assert!(wireguard_key("AQEBAQ==", "key").is_err());
        assert!(wireguard_key("not base64", "key").is_err());
        assert!(wireguard_key("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n", "key").is_err());
    }

    #[test]
    fn validates_cidr_lists_and_prefix_bounds() {
        assert!(wireguard_cidrs("10.66.0.2/32", "address", true).is_ok());
        assert!(wireguard_cidrs("10.66.0.2/32, 10.67.0.0/24", "ips", true).is_ok());
        assert!(wireguard_cidrs("2001:db8::1/128", "ips", true).is_ok());
        assert!(wireguard_cidrs("10.66.0.2/33", "ips", true).is_err());
        assert!(wireguard_cidrs("10.66.0.2", "ips", true).is_err());
        assert!(wireguard_cidrs("not-an-ip/24", "ips", true).is_err());
        assert!(wireguard_cidrs("10.0.0.1/24,10.0.0.2/24", "address", false).is_err());
    }
}
