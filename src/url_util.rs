//! Shared URL, query-string, and host validation helpers.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Percent-encode everything outside the RFC 3986 unreserved set.
pub fn percent_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Append a query string to `base` with every key and value percent-encoded.
pub fn with_query(base: &str, params: &[(&str, &str)]) -> String {
    let mut out = base.to_owned();
    let mut separator = if base.contains('?') { '&' } else { '?' };
    for (key, value) in params {
        out.push(separator);
        separator = '&';
        out.push_str(&percent_encode(key));
        out.push('=');
        out.push_str(&percent_encode(value));
    }
    out
}

/// Strictly decode percent escapes in one URL component.
pub fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_digit(*bytes.get(index + 1)?)?;
            let low = hex_digit(*bytes.get(index + 2)?)?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Decode an `application/x-www-form-urlencoded` query component: `+` is a
/// space, unlike a URL path segment where `+` is literal.
pub fn decode_query(value: &str) -> Option<String> {
    let normalized = value.replace('+', " ");
    percent_decode(&normalized)
}

fn encode_url_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%'
            && index + 2 < bytes.len()
            && hex_digit(bytes[index + 1]).is_some()
            && hex_digit(bytes[index + 2]).is_some()
        {
            out.push('%');
            out.push(char::from(bytes[index + 1]));
            out.push(char::from(bytes[index + 2]));
            index += 3;
            continue;
        }
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        index += 1;
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// A validated public panel base URL without a trailing slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUrl(String);

impl PublicUrl {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        validate_public_url(value).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Scheme and authority without any panel base path.
    pub fn origin(&self) -> String {
        let scheme_end = self.0.find("://").map(|index| index + 3).unwrap_or(0);
        let authority_end = self.0[scheme_end..]
            .find('/')
            .map(|index| scheme_end + index)
            .unwrap_or(self.0.len());
        self.0[..authority_end].to_owned()
    }

    /// Host portion suitable for `host:port` control endpoints.
    pub fn host_for_control(&self) -> String {
        let rest = self
            .0
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(&self.0);
        let authority = rest.split('/').next().unwrap_or(rest);
        if let Some(host) = authority.strip_prefix('[')
            && let Some(end) = host.find(']')
        {
            return format!("[{}]", &host[..end]);
        }
        authority.split(':').next().unwrap_or(authority).to_owned()
    }
}

/// Validate a hostname, IPv4 address, or bracketed/bare IPv6 address.
pub fn validate_host(host: &str) -> Result<(), &'static str> {
    let host = host.trim();
    if host.is_empty() {
        return Err("host must not be empty");
    }
    if host.len() > 253 {
        return Err("host is too long");
    }
    if host.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err("host must not contain whitespace or control characters");
    }
    let bare = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err("bracketed host must be a valid IPv6 address");
        }
        inner
    } else {
        host
    };
    if bare.contains(':') {
        if bare.parse::<Ipv6Addr>().is_err() {
            return Err("host contains an invalid IPv6 address or delimiter");
        }
        return Ok(());
    }
    if bare.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if !bare.is_ascii() {
        return Err("host must be a valid ASCII hostname or IP address");
    }
    let name = bare.strip_suffix('.').unwrap_or(bare);
    if name.is_empty() {
        return Err("host must not be empty");
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            return Err("host is not a valid hostname or IP address");
        }
    }
    Ok(())
}

/// Return a host without brackets, suitable for JSON client fields.
pub fn normalize_host(host: &str) -> Result<String, &'static str> {
    validate_host(host)?;
    let host = host.trim();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Ok(bare.to_owned())
}

/// Format a host for a URL authority, wrapping IPv6 literals in brackets.
pub fn format_host(host: &str) -> Result<String, &'static str> {
    let bare = normalize_host(host)?;
    if bare.parse::<Ipv6Addr>().is_ok() {
        Ok(format!("[{bare}]"))
    } else {
        Ok(bare)
    }
}

/// Validate and normalize a public panel base URL.
pub fn validate_public_url(value: &str) -> Result<String, &'static str> {
    let value = value.trim();
    if value.is_empty() || value.len() > 512 {
        return Err("public URL must be between 1 and 512 characters");
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("public URL must not contain whitespace or control characters");
    }
    let (scheme, rest) = value
        .split_once("://")
        .ok_or("public URL must include http:// or https://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err("public URL scheme must be http or https");
    }
    if rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return Err("public URL must not contain userinfo, a query, or a fragment");
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("public URL must include a host");
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or("public URL has an invalid IPv6 host")?;
        let host = &stripped[..end];
        let remainder = &stripped[end + 1..];
        let port = if remainder.is_empty() {
            None
        } else {
            Some(
                remainder
                    .strip_prefix(':')
                    .ok_or("public URL has an invalid host suffix")?,
            )
        };
        (host, port)
    } else if authority.matches(':').count() > 1 {
        return Err("public URL IPv6 hosts must be enclosed in brackets");
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, Some(port))
    } else {
        (authority, None)
    };
    validate_host(host)?;
    if let Some(port) = port
        && (port.is_empty()
            || !port.chars().all(|ch| ch.is_ascii_digit())
            || port.parse::<u16>().ok().filter(|port| *port > 0).is_none())
    {
        return Err("public URL has an invalid port");
    }
    let path = &rest[authority_end..];
    validate_public_url_path(path)?;
    let path = encode_url_path(path.trim_end_matches('/'));
    if path.is_empty() {
        Ok(format!("{scheme}://{authority}"))
    } else {
        Ok(format!("{scheme}://{authority}{path}"))
    }
}

fn validate_public_url_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() {
        return Ok(());
    }
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
    {
        return Err("public URL has an invalid base path");
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    for segment in trimmed[1..].split('/') {
        if segment.is_empty() {
            return Err("public URL has an invalid base path");
        }
        let decoded = percent_decode(segment).ok_or("public URL has an invalid percent escape")?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('?')
            || decoded.contains('#')
            || decoded.chars().any(char::is_control)
        {
            return Err("public URL has an invalid base path");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_query_components() {
        let url = with_query(
            "/sub/token",
            &[("format", "link"), ("inbound", "a&b=c#d"), ("x", "a b")],
        );
        assert_eq!(url, "/sub/token?format=link&inbound=a%26b%3Dc%23d&x=a%20b");
    }

    #[test]
    fn validates_hosts_and_urls() {
        assert!(validate_host("vpn.example.com").is_ok());
        assert!(validate_host("127.0.0.1").is_ok());
        assert!(validate_host("2001:db8::1").is_ok());
        assert!(validate_host("[2001:db8::1]").is_ok());
        assert!(validate_host("vpn.example.com/evil").is_err());
        assert!(validate_host("user@host").is_err());
        assert!(validate_host("host?x=1").is_err());
        assert!(format_host("2001:db8::1").unwrap() == "[2001:db8::1]");

        assert_eq!(
            validate_public_url("https://panel.example/base/").unwrap(),
            "https://panel.example/base"
        );
        assert_eq!(
            PublicUrl::parse("https://panel.example/base/")
                .unwrap()
                .origin(),
            "https://panel.example"
        );
        assert_eq!(
            validate_public_url("http://[2001:db8::1]:54330").unwrap(),
            "http://[2001:db8::1]:54330"
        );
        assert!(validate_public_url("http://::1:80").is_err());
        assert!(validate_public_url("http://2001:db8::1:443").is_err());
        assert!(validate_public_url("http://[2001:db8::1]:443").is_ok());
        assert!(validate_public_url("ftp://panel.example").is_err());
        assert!(validate_public_url("https://user@panel.example").is_err());
        assert!(validate_public_url("https://panel.example/?x=1").is_err());
        assert!(validate_public_url("https://panel.example/../evil").is_err());
        for invalid in [
            "https://panel.example/%2e%2e/evil",
            "https://panel.example/%2E%2E/evil",
            "https://panel.example/.%2e/evil",
            "https://panel.example/%2f/evil",
            "https://panel.example/base%5c..%5cevil",
            "https://panel.example/base//evil",
            "https://panel.example/base//",
            "https://panel.example/%ZZ",
            "https://panel.example/base%00evil",
            "https://panel.example/base%09evil",
            "https://panel.example/base%3Fevil",
            "https://panel.example/base%23evil",
        ] {
            assert!(validate_public_url(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            validate_public_url("https://panel.example/a%20b/base").unwrap(),
            "https://panel.example/a%20b/base"
        );

        assert_eq!(percent_decode("a%26b").as_deref(), Some("a&b"));
        assert_eq!(percent_decode("bad%ZZ"), None);

        assert_eq!(decode_query("a+b%20c").as_deref(), Some("a b c"));
        assert_eq!(decode_query("a%2Bb").as_deref(), Some("a+b"));
        assert_eq!(decode_query("bad%ZZ"), None);
        assert_eq!(
            validate_public_url("https://panel.example/تست/路径").unwrap(),
            "https://panel.example/%D8%AA%D8%B3%D8%AA/%E8%B7%AF%E5%BE%84"
        );
        assert!(validate_public_url("https://panel.example/%D8").is_err());
        let public = PublicUrl::parse("https://[2001:db8::1]:54330/base/").unwrap();
        assert_eq!(public.as_str(), "https://[2001:db8::1]:54330/base");
        assert_eq!(public.host_for_control(), "[2001:db8::1]");
    }
}
