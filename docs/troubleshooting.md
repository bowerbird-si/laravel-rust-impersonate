# Troubleshooting

Diagnose common HTTP responses, CSRF failures, and `ImpersonateError` variants when using `laravel-rust-impersonate`.

## Error and status reference

| Symptom | Cause | Fix |
| --- | --- | --- |
| `405 Method Not Allowed` on `/impersonate/take/{id}` or `/impersonate/leave` | Request used `GET` instead of `POST` | Submit a `POST` form with a CSRF `_token` field or send a `POST` request with `X-CSRF-TOKEN`. |
| `403 Forbidden` with `X-CSRF-Error: token-mismatch` | Cross-site `POST` or missing CSRF token | Mount routes in `routing.web` and include `_token` (from `session.token()`) or `X-CSRF-TOKEN` on the request. |
| `401 Unauthorized` (`ImpersonateError::Unauthenticated`) | Unauthenticated caller invoked `take` | Ensure the caller is logged in via `Auth<U>` and the session cookie is present. |
| `403 Forbidden` (`ImpersonateError::CannotImpersonate`) | `Impersonatable::can_impersonate()` returned `false` | Check the authenticated user's role/flag in your `Impersonatable` implementation. |
| `403 Forbidden` (`ImpersonateError::CannotBeImpersonated`) | `Impersonatable::can_be_impersonated()` returned `false` | Target user is protected from impersonation; verify your `can_be_impersonated()` logic. |
| `403 Forbidden` (`ImpersonateError::SelfImpersonation`) | Caller tried to impersonate their own ID on the same guard | Do not render or submit a `take` request targeting the current user on the same guard. |
| `403 Forbidden` (`ImpersonateError::AlreadyImpersonating`) | Caller tried to `take` while already impersonating | Call `POST /impersonate/leave` first; nested impersonation is refused. |
| `403 Forbidden` (`ImpersonateError::NotImpersonating`) | Caller invoked `leave` without an active impersonation session | Show the leave button only when `is_impersonating(&session)` is `true`. |
| `403 Forbidden` (`ImpersonateError::ImpersonatorCredentialChanged`) | Original impersonator's password hash changed during impersonation | Expected fail-closed behavior; the session was cleared and the user must log in again. |
| `403 Forbidden` (`ImpersonateError::InvalidSessionState`) | Impersonation session keys were incomplete or missing credential binding | Do not write `impersonated_by` into the session manually; start impersonation through `take()`. |
| `404 Not Found` (`ImpersonateError::UserNotFound`) | Target user ID does not exist or could not be parsed as `U::Id` | Verify the route `{id}` matches `U::Id` and exists in `UserProvider::find`. |
| `500 Internal Server Error` (`ImpersonateError::MissingUserProvider`) | Guard name is not configured (or does not match `default_impersonator_guard` in the adapter) | Omit `{guard_name}` or pass the configured `default_impersonator_guard` (default `"web"`). |
| `500 Internal Server Error` (`ImpersonateError::InvalidRedirectTarget`) | Configured or session redirect target failed validation | Use `"back"`, a relative path starting with `/` (not `//`), or a route name registered in `NamedRouteTable`. |

## Frequently asked questions

### Why did my `remember_web` cookie disappear while impersonating?

`take()` stores the impersonator's `remember_web` cookie in the server-side session and removes it from the browser so Laravel does not treat the impersonator's cookie as conflicting with the impersonated user's session. When `leave()` succeeds, the saved cookie is re-issued on the response and removed from the session. Database `remember_token` columns are never modified.

### Why does a route guarded by `ProtectFromImpersonation` return `403` in API tests and `302` in browser tests?

`ProtectFromImpersonation` inspects `request.expects_json()`. Browser navigation receives a `302` redirect back via `Redirect::back()`, while JSON clients (`Accept: application/json`) receive `403 Forbidden`.
