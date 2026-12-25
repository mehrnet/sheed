//! Opaque subscription token path encoding.
//!
//! Tokens are stored verbatim in `subscriptions.subscription_token` and may
//! contain URL path characters such as `/` or query-like characters such as
//! `?`. When placed in a public URL, only unreserved characters, sub-delimiters,
//! and `/` are left raw; everything else is percent-encoded so query parsing
//! and fragments stay unambiguous.

const MAX_TOKEN_BYTES: usize = 512;

/// Validate a subscription token before using it as an API lookup key.
pub fn validate(token: &str) -> Result<(), &'static str> {
    if token.is_empty() {
        return Err("subscription token must not be empty");
    }
    if token.len() > MAX_TOKEN_BYTES {
        return Err("subscription token is too long");
    }
    if token
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("subscription token must not contain whitespace or control characters");
    }
    if token.contains('\\') {
        return Err("subscription token must not contain backslashes");
    }
    if token
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err("subscription token must not contain empty or dot path segments");
    }
    Ok(())
}

/// Percent-encode one opaque token for use after `/sub/`.
///
/// `/` is deliberately preserved so multi-segment aliases such as
/// `legacy-package/token` keep the same path shape. `?`, `#`, `%`, and all
/// other non-path-safe bytes are encoded.
pub fn encode_path(token: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(token.len());
    for &byte in token.as_bytes() {
        if is_path_safe(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn is_path_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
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
}

/// Decode the raw path suffix captured after `/sub/`.
///
/// The panel's wildcard route normally percent-decodes path parameters before
/// calling handlers; replica nodes parse the raw HTTP request line themselves
/// and use this helper to obtain the canonical token. Malformed `%` escapes are
/// rejected instead of preserved literally so both parsing paths agree.
pub fn decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            else {
                return None;
            };
            out.push((high << 4) | low);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Canonical public path (`/sub/<encoded token>`).
pub fn path(token: &str) -> String {
    format!("/sub/{}", encode_path(token))
}

/// Canonical public URL for one token.
pub fn url(public_url: &str, token: &str) -> String {
    format!("{}{}", public_url.trim_end_matches('/'), path(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_slashes_questions_percent_and_fragments() {
        assert_eq!(encode_path("plain-token_123"), "plain-token_123");
        assert_eq!(encode_path("legacy-package/token"), "legacy-package/token");
        assert_eq!(encode_path("alias?token=1&x=2"), "alias%3Ftoken=1&x=2");
        assert_eq!(encode_path("a%2Fb#fragment"), "a%252Fb%23fragment");
        assert_eq!(encode_path("a b"), "a%20b");
    }

    #[test]
    fn decode_round_trips_encoded_tokens() {
        for token in [
            "plain-token_123",
            "legacy-package/legacy-user-token-123456789",
            "alias?token=1&x=2",
            "a%2Fb#fragment",
            "a b",
            "snowman-☃",
        ] {
            let encoded = encode_path(token);
            assert_eq!(decode_path(&encoded).as_deref(), Some(token), "{encoded}");
        }
        assert_eq!(decode_path("raw/slash").as_deref(), Some("raw/slash"));
        assert_eq!(decode_path("bad%ZZ"), None);
        assert_eq!(decode_path("bad%2"), None);
    }

    #[test]
    fn builds_urls_and_paths() {
        assert_eq!(path("alias?x=1"), "/sub/alias%3Fx=1");
        assert_eq!(
            url("https://panel.example/", "legacy-package/token"),
            "https://panel.example/sub/legacy-package/token"
        );
    }

    #[test]
    fn validation_allows_url_punctuation_and_rejects_unsafe_paths() {
        for token in [
            "a/b",
            "a?b",
            "a%2Fb",
            "a=b&c",
            "legacy-package/legacy-user-token-123456789",
            "token-123",
        ] {
            assert_eq!(validate(token), Ok(()), "{token}");
        }
        for token in [
            "",
            "a b",
            "a\nb",
            "a\\b",
            "a/b\\c",
            ".",
            "..",
            "/",
            "/a",
            "a/",
            "a//b",
            "a/./b",
            "a/../b",
            "legacy/..",
        ] {
            assert!(validate(token).is_err(), "{token}");
        }
        assert!(validate(&"x".repeat(MAX_TOKEN_BYTES + 1)).is_err());
    }
}
