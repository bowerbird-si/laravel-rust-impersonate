# Security

Review the trust boundaries, enforced invariants, and application responsibilities for `laravel-rust-impersonate`.

## What the package enforces

- **Policy checks on every `take`:** Both `Impersonatable::can_impersonate()` and `Impersonatable::can_be_impersonated()` run inside `ImpersonateManager::take` and `LaravelImpersonate::take` on every programmatic and HTTP invocation.
- **No self-impersonation or nested impersonation:** Impersonating yourself on the same guard fails with `ImpersonateError::SelfImpersonation` (`403`). Starting a second impersonation while already impersonating fails with `ImpersonateError::AlreadyImpersonating` (`403`).
- **Session ID and CSRF token regeneration:** Both `take` and `leave` rotate the session ID (and CSRF token in Laravel for Rust) so a session fixed before a privilege transition cannot be reused afterward.
- **POST + CSRF routes:** `route.impersonate::<U, P>()` registers `POST` routes only, requiring Laravel for Rust's `PreventRequestForgery` middleware in the `web` group. `GET` requests return `405 Method Not Allowed`.
- **Server-side `leave` integrity:** `leave()` accepts no user ID or guard argument from callers or HTTP requests. It restores only the server-recorded impersonator on the server-recorded guard after verifying a constant-time SHA-256 credential binding digest (`subtle::ConstantTimeEq`).
- **Fail-closed credential invalidation:** If the impersonator's password hash changes or their account is deleted while impersonating, `leave()` clears authentication and impersonation state, invalidates the session, and returns `ImpersonateError::ImpersonatorCredentialChanged` (`403`) or `UserNotFound` (`404`).
- **Remember-me cookie isolation:** `quiet_login` and `quiet_logout` never mutate database `remember_token` values. Incoming `remember_web*` cookies are validated (RFC 6265 token characters, bounded length), saved in the session, removed from the browser during impersonation, restored on `leave()`, and purged from the session on `leave()` and `clear()`.
- **Open-redirect and CRLF rejection:** `parse_redirect_target` rejects empty strings, ASCII control characters, protocol-relative URLs (`//...`), backslashes, and unconfigured external URLs.
- **No secret leakage in errors:** Error messages never include password hashes, remember tokens, session IDs, or raw cookie values.

## What your application must still do

1. **Override `can_impersonate()` and `can_be_impersonated()`:** Matching upstream `lab404/laravel-impersonate`, both trait methods default to `true`. Always override them on your user model so only authorized staff can impersonate and privileged accounts cannot be impersonated.
2. **Mount routes inside `routing.web`:** `EncryptCookies`, `StartSession`, and `PreventRequestForgery` must wrap the impersonation endpoints. Do not exempt `/impersonate/*` from CSRF verification.
3. **Clear impersonation on standard login and logout:** Call `on_real_login(&session)` and `on_real_logout(&session)` in your standard login and logout handlers.
4. **Protect sensitive endpoints:** Apply `ProtectFromImpersonation::new()` to password changes, MFA management, API key creation, and billing routes so impersonating sessions cannot perform restricted account actions.
5. **Audit impersonation sessions:** Listen for `TakeImpersonation` and `LeaveImpersonation` and log actor ID, target ID, guard, timestamp, and request metadata to your audit store.

## Threat model and vulnerability reporting

The full threat model lives in [`design/threat-model.md`](../design/threat-model.md). To report a security vulnerability privately, see [`SECURITY.md`](../SECURITY.md).
