# Configuration

Configure session keys, the default guard, redirect destinations, and named routes using `ImpersonateConfig` and `NamedRouteTable`.

## Options reference

All defaults match PHP's `config/laravel-impersonate.php`:

| PHP config key | Rust `ImpersonateConfig` field | Default | Purpose |
| --- | --- | --- | --- |
| `session_key` | `session_key` | `"impersonated_by"` | Session key storing the original impersonator's auth identifier |
| `session_guard` | `session_guard` | `"impersonator_guard"` | Session key storing the original impersonator's guard name |
| `session_guard_using` | `session_guard_using` | `"impersonator_guard_using"` | Session key storing the explicit target guard name while impersonating |
| `default_impersonator_guard` | `default_impersonator_guard` | `"web"` | Default guard used when no explicit guard parameter is supplied |
| `take_redirect_to` | `take_redirect_to` | `"/"` | Destination after `take`: relative path, `"back"`, or a route name |
| `leave_redirect_to` | `leave_redirect_to` | `"/"` | Destination after `leave`: relative path, `"back"`, or a route name |
| *(constant `REMEMBER_PREFIX`)* | `remember_cookie_prefix` | `"remember_web"` | Cookie prefix preserved in session during impersonation and restored on `leave` |
| *(session key)* | `leave_redirect_session_key` | `"laravel-impersonate:leave_redirect_to"` | One-shot session key overriding `leave_redirect_to` |

## Building a validated configuration

Use the builder methods on `ImpersonateConfig` and pass it to `ImpersonateServiceProvider::with_config`:

```rust
use laravel_rust_impersonate::{
    ImpersonateConfig, ImpersonateServiceProvider, NamedRouteTable,
};

fn build_provider() -> Result<ImpersonateServiceProvider, laravel_rust_impersonate::ImpersonateError> {
    let config = ImpersonateConfig::new()
        .with_session_key("impersonated_by")
        .with_session_guard("impersonator_guard")
        .with_session_guard_using("impersonator_guard_using")
        .with_default_impersonator_guard("web")
        .with_take_redirect_to("dashboard")
        .with_leave_redirect_to("admin.users");

    let routes = NamedRouteTable::new()
        .with_route("dashboard", "/dashboard")
        .with_route("admin.users", "/admin/users");

    Ok(ImpersonateServiceProvider::with_config(config)?
        .with_routes(routes)
        .with_provider::<Users>())
}
```

`ImpersonateConfig::validate()` rejects empty strings, ASCII control characters, unsafe configured redirect targets, invalid cookie token names, reserved framework session prefixes (`_auth`, `_token`, `_flash`, `_previous`), and colliding or dotted-path-aliasing values across the entire package key namespace (`session_key`, `session_guard`, `session_guard_using`, `{session_key}:binding`, `{session_key}:grant`, `remember_cookie_prefix`, and `leave_redirect_session_key`) with `ImpersonateError::InvalidConfiguration`.

## Session driver and multi-node grant store

Impersonation requires a **server-side session driver** (`SESSION_DRIVER=file`, `database`, `redis`, `memory` for tests, or a custom server-side store). Laravel for Rust's default stateless `cookie` session driver is rejected with `ImpersonateError::UnsupportedSessionDriver` because saved cookies cannot be revoked on `leave()`.

By default, `ImpersonateServiceProvider` uses an atomic `InMemoryGrantStore` for single-use restoration grants. For multi-node deployments, implement `laravel_rust_impersonate::GrantStore` backed by Redis or your database and register it with `.with_grant_store(Arc::new(store))`.

## Redirect targets and validation

Both `take_redirect_to` and `leave_redirect_to` accept:

- A relative path starting with a single `/` (for example `"/"` or `"/dashboard?tab=overview"`).
- The literal keyword `"back"` to redirect to the previous same-origin page (validating both `Referer` and `_previous.url` against `app.url`, falling back to `"/"`).
- A route name registered in `NamedRouteTable`.

To prevent open redirects and header injection, `parse_redirect_target` rejects empty strings, ASCII control characters (`\r`, `\n`, `\0`), protocol-relative paths (`//evil.example`), backslashes, and unconfigured external URLs (`https://evil.example`, `javascript:...`) with `ImpersonateError::InvalidRedirectTarget`.

## One-shot leave redirect override

Store a relative path, `"back"`, or registered route name under `"laravel-impersonate:leave_redirect_to"` in the session before leaving impersonation:

```rust
use laravel::session::Session;

fn remember_return_path(session: &Session) {
    session.put("laravel-impersonate:leave_redirect_to", "/admin/tickets/42");
}
```

`get_leave_redirect_to` reads the value once, deletes the key from the session, validates the target, and redirects there instead of `config.leave_redirect_to`.

## Clearing impersonation on real login or logout

Laravel for Rust dispatches `laravel::auth::events::LoggedIn` and `laravel::auth::events::LoggedOut` on `Auth::login`, `Auth::attempt`, and `logout`. Because the framework has no `quietLogin` or `quietLogout` equivalent, a successful `take` or `leave` emits `LoggedIn` as well (not `LoggedOut`, a difference from PHP). `LoggedOut` fires only on a real `Auth::logout` or during fail-closed teardown if a switch fails after login.

Keep login/logout cleanup explicit: call `on_real_login(&session).await` and `on_real_logout(&session).await` (or `LaravelImpersonate::try_clear(&session)`) in your standard login and logout handlers so stale impersonation keys are cleared and active grants are revoked. **Do not clear impersonation from a `LoggedIn` event listener**, because that listener also runs during `take` and `leave` and can interfere with or end an impersonation transition. As defense in depth, restoration grants are bound to the post-`take` session ID, so a separate login or logout cannot inherit them even if a hook is omitted.
