// Ported from lab404/laravel-impersonate 1.7.8 (MIT).

//! Safe redirect target parsing and validation for `take_redirect_to` and `leave_redirect_to`.

use crate::error::ImpersonateError;
use crate::traits::RouteResolver;

/// Maximum length of a redirect target accepted by [`parse_redirect_target`].
pub const MAX_REDIRECT_TARGET_LEN: usize = 2048;

/// Validated redirect destination returned by `ImpersonateManager::get_take_redirect_to`
/// and `ImpersonateManager::get_leave_redirect_to`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedirectTarget {
    /// Redirect to the previous page (`"back"` in PHP config).
    Back,
    /// Redirect to a validated relative path or resolved application route URL.
    Location(String),
}

impl RedirectTarget {
    /// Returns `"back"` for [`Self::Back`] or the location string for [`Self::Location`].
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Back => "back",
            Self::Location(loc) => loc.as_str(),
        }
    }
}

/// Parses and validates a redirect setting (config value or session override).
///
/// Resolution order mirrors PHP `ImpersonateManager::getTakeRedirectTo()` and
/// `ImpersonateManager::getLeaveRedirectTo()`:
///
/// 1. Rejects empty, oversized, or control-character-bearing inputs.
/// 2. If `raw == "back"`, returns [`RedirectTarget::Back`].
/// 3. If `routes.resolve_route(raw)` returns `Some(url)`, validates that `url` contains no
///    control characters or forbidden schemes (`javascript:`, `data:`, `vbscript:`) and returns
///    [`RedirectTarget::Location`].
/// 4. Otherwise treats `raw` as a relative URI path: it must start with a single `'/'`
///    (never `"//"`, never containing `'\\'`, never containing control characters), preventing
///    open-redirect and CRLF header-injection attacks.
///
/// # Errors
///
/// Returns [`ImpersonateError::InvalidRedirectTarget`] if `raw` is empty, too long, contains
/// control characters, or points to an unvalidated external/protocol-relative target.
pub fn parse_redirect_target(
    raw: &str,
    routes: &dyn RouteResolver,
) -> Result<RedirectTarget, ImpersonateError> {
    if raw.is_empty() {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "redirect target is empty",
        });
    }
    if raw.len() > MAX_REDIRECT_TARGET_LEN {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "redirect target exceeds maximum length",
        });
    }
    if has_disallowed_chars(raw) {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "redirect target contains control or whitespace-injection characters",
        });
    }

    if raw == "back" {
        return Ok(RedirectTarget::Back);
    }

    if let Some(resolved) = routes.resolve_route(raw) {
        validate_resolved_route_url(&resolved)?;
        return Ok(RedirectTarget::Location(resolved));
    }

    validate_relative_path(raw)?;
    Ok(RedirectTarget::Location(raw.to_owned()))
}

/// Validates a configured redirect value before route resolution (`"back"`, safe relative path,
/// or syntactically safe route name without scheme delimiters or backslashes).
pub(crate) fn validate_configured_redirect(raw: &str) -> Result<(), ImpersonateError> {
    if raw.is_empty() || raw.len() > MAX_REDIRECT_TARGET_LEN || has_disallowed_chars(raw) {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "redirect target is empty, oversized, or contains control characters",
        });
    }
    if raw == "back" {
        return Ok(());
    }
    if raw.starts_with('/') {
        return validate_relative_path(raw);
    }
    // Route name: must not look like a URL scheme, protocol-relative path, or contain whitespace/backslashes.
    if raw.contains(':') || raw.contains('\\') || raw.chars().any(char::is_whitespace) {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "configured redirect must be 'back', a relative path, or a route name",
        });
    }
    Ok(())
}

fn has_disallowed_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f) || s.chars().any(char::is_control)
}

fn validate_resolved_route_url(url: &str) -> Result<(), ImpersonateError> {
    if url.is_empty() || url.len() > MAX_REDIRECT_TARGET_LEN || has_disallowed_chars(url) {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "resolved route URL is empty, oversized, or contains control characters",
        });
    }
    if url.starts_with('/') {
        return validate_relative_path(url);
    }

    let lower = url.to_ascii_lowercase();
    if (lower.starts_with("http://") || lower.starts_with("https://")) && !url.contains('\\') {
        return Ok(());
    }

    Err(ImpersonateError::InvalidRedirectTarget {
        reason: "resolved route URL must be a relative path or http(s) URL",
    })
}

fn validate_relative_path(path: &str) -> Result<(), ImpersonateError> {
    if !path.starts_with('/') {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "redirect path must be a relative path starting with '/' or a known route name",
        });
    }
    if path.starts_with("//") {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "protocol-relative redirect targets are forbidden",
        });
    }
    if path.contains('\\') {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "backslashes in redirect paths are forbidden",
        });
    }
    // Reject leading whitespace tricks or embedded whitespace in path segment before '?' or '#'.
    let before_query = path.split(['?', '#']).next().unwrap_or(path);
    if before_query.chars().any(char::is_whitespace) {
        return Err(ImpersonateError::InvalidRedirectTarget {
            reason: "redirect path must not contain raw whitespace",
        });
    }
    Ok(())
}
