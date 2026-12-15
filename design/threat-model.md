# Threat model

`laravel-rust-impersonate` enables authorized users (such as support staff or administrators) to temporarily assume another user's identity in a session-authenticated application and return to their original identity. Because impersonation crosses authentication and privilege boundaries, any flaw in authorization, session handling, or state restoration can result in privilege escalation or account takeover.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Server-side session store (encrypted/authenticated cookie or server-side store managed by `laravel-rust`) | HTTP request path parameters (`{id}`, `{guard_name}`), query strings, form fields, `Referer` headers, and client cookies |
| Application configuration (`ImpersonateConfig`, registered guards, user providers, and `Impersonatable` policy hooks) | Raw `Cookie` header strings and session-provided redirect strings (`laravel-impersonate:leave_redirect_to`) before validation |
| Application event listeners and authenticated `UserProvider` lookups | Cross-site browser requests (CSRF) targeting impersonation endpoints |

Adversaries:

- An unauthenticated visitor or low-privilege user attempting to invoke `take` or `leave` routes directly or via crafted IDs/guard names.
- An already-impersonating session attempting to chain (nest) impersonation into a third user or escalate back into a higher-privileged account.
- A cross-site attacker tricking an authenticated administrator's browser into visiting a `take` or `leave` URL (CSRF / prefetch / image-tag request).
- A session-fixation attacker who planted a known session ID before privilege change or restoration.
- A revoked or password-changed administrator whose impersonation session outlives credential rotation.
- An attacker supplying a crafted redirect target (`//evil.example`, `javascript:...`, CR/LF header injection) or oversized/malformed remember-me cookies.

## Assets

- Integrity of authentication boundaries: only users permitted by `can_impersonate()` may impersonate, and only users permitted by `can_be_impersonated()` may be impersonated.
- Integrity of session restoration (`leave`): leaving impersonation must restore only the server-recorded impersonator on the server-recorded guard, and only if that impersonator's credentials have not changed.
- Confidentiality of credentials and remember tokens: password hashes, remember tokens, and session identifiers must never be mutated during impersonation, leaked in logs, or exposed in error messages.
- Session fixation resistance: session IDs and CSRF tokens must rotate on every identity transition (`take` and `leave`).

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| Programmatic or HTTP bypass of authorization hooks | `ImpersonateManager::take()` and `LaravelImpersonate::take()` reload and authorize using the authoritative guard-loaded actor and provider-loaded target (never trusting caller-supplied user structs), enforcing `can_impersonate()`, `can_be_impersonated()`, actor identity match, no self-impersonation on the same guard, and no nested impersonation on every call. | `crates/laravel-rust-impersonate-core/src/manager.rs`, `crates/laravel-rust-impersonate/src/adapter.rs`, `crates/laravel-rust-impersonate/src/routes.rs` |
| Self-impersonation or nested impersonation chains | `take()` refuses when `is_impersonating()` is already true (`AlreadyImpersonating`), when any partial/orphaned package session key exists (`InvalidSessionState`), or when `from.impersonate_id() == to.impersonate_id()` on the same guard (`SelfImpersonation`). Same ID on a distinct guard (different user table/provider) remains allowed when both policy hooks allow it. | `crates/laravel-rust-impersonate-core/src/manager.rs`, `crates/laravel-rust-impersonate/src/adapter.rs` |
| Cross-site request forgery on take/leave routes | Built-in routes register `POST /impersonate/take/{id}/{guard_name?}` and `POST /impersonate/leave` (instead of `GET`), requiring Laravel's `web` middleware group (`StartSession` + `PreventRequestForgery` CSRF verification) and authenticated session state. | `crates/laravel-rust-impersonate/src/routes.rs` |
| Session fixation across privilege transitions | Both `take()` and `leave()` regenerate the session ID (and CSRF token in `laravel-rust` `Session::regenerate()`) on every identity transition. | `crates/laravel-rust-impersonate-core/src/manager.rs`, `crates/laravel-rust-impersonate/src/adapter.rs` |
| Arbitrary user takeover or out-of-band login inheritance via `leave()` | `leave()` accepts no user ID or guard parameter from callers or HTTP requests. It reads `session_key` and `session_guard` exclusively from the server-side session, refuses when no package state exists (`NotImpersonating` / `403`), verifies a length-prefixed SHA-256 digest binding `(impersonator_guard, impersonator_id, impersonator_password_hash, target_guard, target_id)` against the currently active impersonated user in constant time, and fails closed (logging out, purging all package keys, and regenerating/invalidating the session) if any key is missing, partial, malformed, or mismatched. | `crates/laravel-rust-impersonate-core/src/manager.rs`, `crates/laravel-rust-impersonate/src/adapter.rs` |
| Stale impersonation surviving impersonator password change | At `take()`, the impersonator's password hash (distinguishing `None` from `Some("")`) and active target identity are bound into a 64-hex SHA-256 digest stored in the session. On `leave()`, the live impersonator record's password hash and active impersonated user ID are verified in constant time (`subtle::ConstantTimeEq`). Any mismatch fails closed with `ImpersonatorCredentialChanged`, logs out the active guard, clears all impersonation keys, and regenerates/invalidates the session. | `crates/laravel-rust-impersonate-core/src/manager.rs`, `crates/laravel-rust-impersonate/src/adapter.rs` |
| Password-hash session mismatch (`AuthenticateSession`) | Guard switching updates `password_hash_<guard>` (and in `laravel-rust`, `Auth<U>::login` updates the `_auth.web` password fingerprint) for the active user on both `take()` and `leave()`, clearing the previous guard's hash key so stale hashes cannot linger. | `crates/laravel-rust-impersonate-core/src/memory.rs`, `crates/laravel-rust-impersonate/src/adapter.rs` |
| Remember-me cookie leakage or DB token corruption | `quiet_login` / `quiet_logout` never rotate the database `remember_token`. On `take()`, any matching `remember_web*` cookie is validated (RFC 6265 token characters, bounded length), saved into the session, and forgotten on the response. On `leave()`, the saved cookie is re-queued and the session copy is immediately removed. `clear()` (also triggered on real login/logout) purges the saved cookie entry. | `crates/laravel-rust-impersonate-core/src/cookie.rs`, `crates/laravel-rust-impersonate-core/src/manager.rs`, `crates/laravel-rust-impersonate/src/adapter.rs` |
| Open redirect or CRLF header injection in redirect targets | `parse_redirect_target` rejects empty strings, ASCII control characters (`\r`, `\n`, `\0`), protocol-relative URLs (`//...`), backslashes, and external URL schemes (`http:`, `https:`, `javascript:`, `data:`), accepting only `'back'`, single-slash relative paths, or explicitly resolved application route names. | `crates/laravel-rust-impersonate-core/src/redirect.rs`, `fuzz/fuzz_targets/parse_redirect_target.rs` |
| Protected endpoints accessed while impersonating | `ProtectFromImpersonation` middleware checks `is_impersonating()` before invoking the next handler and fails closed (redirecting back for browser requests or returning `403` for JSON requests) without executing the handler. | `crates/laravel-rust-impersonate/src/middleware.rs` |
| Credential or secret exposure in logs or errors | Errors contain static messages and guard names only — never password hashes, remember tokens, session IDs, or raw cookie values. | `crates/laravel-rust-impersonate-core/src/error.rs` |

## Assumptions

- Applications override `Impersonatable::can_impersonate()` and `Impersonatable::can_be_impersonated()` for their user models (matching upstream `lab404/laravel-impersonate`, the trait defaults return `true` unless overridden; `docs/security.md` explicitly warns developers to implement restrictive authorization logic before enabling routes).
- Applications mount impersonation routes inside Laravel's `web` middleware group so `EncryptCookies`, `StartSession`, and `PreventRequestForgery` run on every request.
- Applications invoke `ImpersonateManager::on_real_login` / `on_real_logout` (or the adapter's login/logout helpers) when performing standard non-impersonation logins or logouts so residual impersonation keys are cleared.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all conformance and security unit/integration tests, and the fuzz targets over their committed seed corpora.
