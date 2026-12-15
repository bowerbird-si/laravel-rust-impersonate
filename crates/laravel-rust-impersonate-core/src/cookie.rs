// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Remember-me cookie matching, bounded parsing, and session serialization.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::ImpersonateError;

/// Default cookie name prefix preserved across take/leave
/// (PHP `ImpersonateManager::REMEMBER_PREFIX`).
pub const DEFAULT_REMEMBER_COOKIE_PREFIX: &str = "remember_web";

/// Maximum accepted remember-me cookie name length in bytes.
pub const MAX_COOKIE_NAME_LEN: usize = 256;

/// Maximum accepted remember-me cookie value length in bytes.
pub const MAX_COOKIE_VALUE_LEN: usize = 4096;

/// Maximum total `Cookie` header bytes scanned by [`parse_cookie_header`].
pub const MAX_COOKIE_HEADER_BYTES: usize = 32 * 1024;

/// Maximum number of cookie pairs parsed by [`parse_cookie_header`].
pub const MAX_COOKIE_COUNT: usize = 128;

/// Saved remember-me cookie stored in the session during impersonation.
///
/// [`fmt::Debug`] always redacts `value` so recaller tokens cannot leak into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RememberCookieRecord {
    /// Exact cookie name (e.g. `"remember_web_59ba36..."` or `"remember_web"`).
    pub name: String,
    /// Cookie value preserved for restoration on `leave`.
    pub value: String,
}

impl fmt::Debug for RememberCookieRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberCookieRecord")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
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

    /// Deserializes from a session JSON value (`[name, value]`) and verifies that the stored
    /// cookie name is authorized under `prefix` (exact match or `{prefix}_*`).
    #[must_use]
    pub fn from_session_value_for_prefix(value: &Value, prefix: &str) -> Option<Self> {
        let record = Self::from_session_value(value)?;
        if !is_authorized_remember_cookie_name(&record.name, prefix) {
            return None;
        }
        Some(record)
    }
}

/// Returns `true` when `name` is a valid cookie token that matches `prefix` exactly
/// (e.g. `"remember_web"`) or as a Laravel recaller hash suffix (`"{prefix}_..."`).
///
/// Arbitrary substring matches (such as `"foo_remember_web"`) are rejected so unrelated
/// application cookies cannot shadow or masquerade as the guard's recaller cookie.
#[must_use]
pub fn is_authorized_remember_cookie_name(name: &str, prefix: &str) -> bool {
    if prefix.is_empty() || !is_valid_cookie_name(prefix) || !is_valid_cookie_name(name) {
        return false;
    }
    if name == prefix {
        return true;
    }
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('_') && rest.len() > 1)
}

/// Returns all unique cookie names in `cookies` that match `prefix` (exact or `{prefix}_*`).
#[must_use]
pub fn matching_remember_cookie_names(cookies: &[(String, String)], prefix: &str) -> Vec<String> {
    let mut names = Vec::new();
    for (name, _) in cookies {
        if is_authorized_remember_cookie_name(name, prefix) && !names.iter().any(|n| n == name) {
            names.push(name.clone());
        }
    }
    names
}

/// Strictly selects the single authorized remember-me cookie matching `prefix`.
///
/// - Rejects ambiguous inputs when more than one cookie entry matches `prefix`.
/// - Rejects matching cookies whose values fail [`is_valid_cookie_value`].
/// - Never matches unrelated cookies that merely contain `prefix` as a substring.
///
/// # Errors
///
/// Returns [`ImpersonateError::InvalidSessionState`] when multiple matching recaller cookies
/// are present or a matching cookie has an invalid value.
pub fn find_remember_cookie_strict(
    cookies: &[(String, String)],
    prefix: &str,
) -> Result<Option<RememberCookieRecord>, ImpersonateError> {
    if prefix.is_empty() || !is_valid_cookie_name(prefix) {
        return Ok(None);
    }

    let mut matched: Option<RememberCookieRecord> = None;
    for (name, value) in cookies {
        if !is_authorized_remember_cookie_name(name, prefix) {
            continue;
        }
        if matched.is_some() {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "ambiguous remember cookie",
            });
        }
        let Some(record) = RememberCookieRecord::new(name.clone(), value.clone()) else {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "invalid remember cookie value",
            });
        };
        matched = Some(record);
    }
    Ok(matched)
}

/// Finds the single valid cookie matching `prefix` (exact match or `{prefix}_*`), returning
/// `None` if no matching cookie exists, if the value is invalid, or if multiple cookies match.
#[must_use]
pub fn find_remember_cookie(cookies: &[(String, String)], prefix: &str) -> Option<RememberCookieRecord> {
    find_remember_cookie_strict(cookies, prefix).ok().flatten()
}

/// Strictly parses a raw HTTP `Cookie` header (`"a=1; b=2"`) in a single bounded pass,
/// failing closed with [`ImpersonateError::InvalidSessionState`] if the header exceeds
/// [`MAX_COOKIE_HEADER_BYTES`] or contains more than [`MAX_COOKIE_COUNT`] entries.
///
/// Only ASCII spaces (`' '`) and horizontal tabs (`'\t'`) are trimmed around separators;
/// control characters such as `\r`, `\n`, and `\0` are never silently stripped and cause
/// the affected entry to be skipped.
///
/// # Errors
///
/// Returns [`ImpersonateError::InvalidSessionState`] when `header` exceeds
/// [`MAX_COOKIE_HEADER_BYTES`] or has more than [`MAX_COOKIE_COUNT`] `;`-delimited entries.
pub fn try_parse_cookie_header(header: &str) -> Result<Vec<(String, String)>, ImpersonateError> {
    if header.len() > MAX_COOKIE_HEADER_BYTES {
        return Err(ImpersonateError::InvalidSessionState {
            reason: "cookie header exceeds safety limits",
        });
    }

    let mut out = Vec::new();
    let mut entries = 0usize;
    for pair in header.split(';') {
        entries += 1;
        if entries > MAX_COOKIE_COUNT {
            return Err(ImpersonateError::InvalidSessionState {
                reason: "cookie header exceeds safety limits",
            });
        }
        let trimmed = trim_ows(pair);
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let name = trim_ows(raw_name);
        let val = trim_ows(raw_val);
        if is_valid_cookie_name(name) && is_valid_cookie_value(val) {
            out.push((name.to_owned(), val.to_owned()));
        }
    }
    Ok(out)
}

/// Parses a raw HTTP `Cookie` header (`"a=1; b=2"`) into `(name, value)` pairs in a single
/// bounded pass, skipping malformed entries without panicking.
///
/// Only ASCII spaces (`' '`) and horizontal tabs (`'\t'`) are trimmed around separators;
/// control characters such as `\r`, `\n`, and `\0` are never silently stripped and cause
/// the affected entry to be rejected. Scanning stops once [`MAX_COOKIE_HEADER_BYTES`] or
/// [`MAX_COOKIE_COUNT`] is reached. Security-sensitive callers should prefer
/// [`try_parse_cookie_header`] so oversized headers fail closed.
#[must_use]
pub fn parse_cookie_header(header: &str) -> Vec<(String, String)> {
    let bounded = if header.len() > MAX_COOKIE_HEADER_BYTES {
        let mut end = MAX_COOKIE_HEADER_BYTES;
        while end > 0 && !header.is_char_boundary(end) {
            end -= 1;
        }
        &header[..end]
    } else {
        header
    };

    let mut out = Vec::new();
    for pair in bounded.split(';') {
        if out.len() >= MAX_COOKIE_COUNT {
            break;
        }
        let trimmed = trim_ows(pair);
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_name, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let name = trim_ows(raw_name);
        let val = trim_ows(raw_val);
        if is_valid_cookie_name(name) && is_valid_cookie_value(val) {
            out.push((name.to_owned(), val.to_owned()));
        }
    }
    out
}

/// Trims RFC 9110 optional whitespace (SP / HTAB) only, never control characters.
fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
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
