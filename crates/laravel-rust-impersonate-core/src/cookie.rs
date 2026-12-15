// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Remember-me cookie matching, parsing, and session serialization.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default cookie name prefix preserved across take/leave
/// (PHP `ImpersonateManager::REMEMBER_PREFIX`).
pub const DEFAULT_REMEMBER_COOKIE_PREFIX: &str = "remember_web";

/// Maximum accepted remember-me cookie name length in bytes.
pub const MAX_COOKIE_NAME_LEN: usize = 256;

/// Maximum accepted remember-me cookie value length in bytes.
pub const MAX_COOKIE_VALUE_LEN: usize = 4096;

/// Saved remember-me cookie stored in the session during impersonation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RememberCookieRecord {
    /// Exact cookie name (e.g. `"remember_web_59ba36..."` or `"remember_web"`).
    pub name: String,
    /// Cookie value preserved for restoration on `leave`.
    pub value: String,
}

impl RememberCookieRecord {
    /// Creates a validated [`RememberCookieRecord`].
    ///
    /// Returns `None` if `name` is not a valid RFC 6265 cookie-name token,
    /// or if `value` is empty, oversized, or contains ASCII control characters.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Option<Self> {
        let name = name.into();
        let value = value.into();
        if !is_valid_cookie_name(&name) || !is_valid_cookie_value(&value) {
            return None;
        }
        Some(Self { name, value })
    }

    /// Serializes into the two-element JSON array `[name, value]` matching upstream PHP session layout.
    #[must_use]
    pub fn to_session_value(&self) -> Value {
        Value::Array(vec![
            Value::String(self.name.clone()),
            Value::String(self.value.clone()),
        ])
    }

    /// Deserializes from a session JSON value (`[name, value]`), validating both name and value.
    #[must_use]
    pub fn from_session_value(value: &Value) -> Option<Self> {
        let arr = value.as_array()?;
        if arr.len() != 2 {
            return None;
        }
        let name = arr[0].as_str()?;
        let val = arr[1].as_str()?;
        Self::new(name, val)
    }
}

/// Finds the first valid cookie matching `prefix` (matching upstream `strpos($name, $prefix) !== false`
/// while requiring valid RFC 6265 cookie token syntax and non-empty bounded values).
#[must_use]
pub fn find_remember_cookie(cookies: &[(String, String)], prefix: &str) -> Option<RememberCookieRecord> {
    if prefix.is_empty() || !is_valid_cookie_name(prefix) {
        return None;
    }

    for (name, value) in cookies {
        if name.contains(prefix)
            && let Some(record) = RememberCookieRecord::new(name.clone(), value.clone())
        {
            return Some(record);
        }
    }
    None
}

/// Parses a raw HTTP `Cookie` header (`"a=1; b=2"`) into `(name, value)` pairs,
/// skipping malformed entries without panicking.
#[must_use]
pub fn parse_cookie_header(header: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in header.split(';') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let name = raw_name.trim();
        let val = raw_val.trim();
        if is_valid_cookie_name(name) && is_valid_cookie_value(val) {
            out.push((name.to_owned(), val.to_owned()));
        }
    }
    out
}

/// Validates RFC 6265 token characters for cookie names and enforces [`MAX_COOKIE_NAME_LEN`].
#[must_use]
pub fn is_valid_cookie_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_COOKIE_NAME_LEN {
        return false;
    }
    name.bytes().all(is_tchar)
}

/// Validates cookie value bounds and rejects ASCII control characters (`\r`, `\n`, `\0`, etc.).
#[must_use]
pub fn is_valid_cookie_value(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_COOKIE_VALUE_LEN {
        return false;
    }
    value.bytes().all(|b| b >= 0x20 && b != 0x7f && b != b';')
}

/// RFC 7230 / RFC 6265 token character check.
const fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'^' | b'_' | b'`'
            | b'a'..=b'z'
            | b'|' | b'~'
    )
}
