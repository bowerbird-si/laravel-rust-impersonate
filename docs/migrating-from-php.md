# Migrating from PHP

Map `lab404/laravel-impersonate` 1.7.8 APIs, config keys, routes, and Blade directives to `laravel-rust-impersonate`, including every deliberate difference.

## Before and after

PHP (`routes/web.php` and `app/Models/User.php`):

```php
// Model
use Lab404\Impersonate\Models\Impersonate;

class User extends Authenticatable
{
    use Impersonate;

    public function canImpersonate(): bool { return (bool) $this->is_admin; }
    public function canBeImpersonated(): bool { return (bool) $this->allow_impersonation; }
}

// Routes
Route::impersonate();
Route::get('/billing', [BillingController::class, 'index'])->middleware('impersonate.protect');
```

Rust (`laravel-rust-impersonate`):

```rust
use laravel::routing::Router;
use laravel_rust_impersonate::{
    Impersonatable, ImpersonateRouterExt, ProtectFromImpersonation,
};

impl Impersonatable for User {
    fn impersonate_id(&self) -> String {
        self.id.to_string()
    }

    fn can_impersonate(&self) -> bool {
        self.is_admin
    }

    fn can_be_impersonated(&self) -> bool {
        self.allow_impersonation
    }
}

fn routes(route: &mut Router) {
    route.impersonate::<User, Users>();
    route
        .get("/billing", billing_index)
        .middleware(ProtectFromImpersonation::new());
}
```

## API mapping

| PHP (`lab404/laravel-impersonate` 1.7.8) | Rust (`laravel-rust-impersonate` / `core`) |
| --- | --- |
| `config('laravel-impersonate.session_key')` | `ImpersonateConfig::session_key` (default `"impersonated_by"`) |
| `config('laravel-impersonate.session_guard')` | `ImpersonateConfig::session_guard` (default `"impersonator_guard"`) |
| `config('laravel-impersonate.session_guard_using')` | `ImpersonateConfig::session_guard_using` (default `"impersonator_guard_using"`) |
| `config('laravel-impersonate.default_impersonator_guard')` | `ImpersonateConfig::default_impersonator_guard` (default `"web"`) |
| `config('laravel-impersonate.take_redirect_to')` | `ImpersonateConfig::take_redirect_to` (default `"/"`) |
| `config('laravel-impersonate.leave_redirect_to')` | `ImpersonateConfig::leave_redirect_to` (default `"/"`) |
| `session()->put('laravel-impersonate:leave_redirect_to', ...)` | `session.put("laravel-impersonate:leave_redirect_to", ...)` |
| `ImpersonateManager::take($from, $to, $guard)` | `LaravelImpersonate::take(...)` / `ImpersonateManager::take(...)` |
| `ImpersonateManager::leave()` | `LaravelImpersonate::leave(...)` / `ImpersonateManager::leave(...)` |
| `ImpersonateManager::isImpersonating()` | `LaravelImpersonate::is_impersonating(&session)` |
| `ImpersonateManager::getImpersonatorId()` | `LaravelImpersonate::get_impersonator_id(&session)` |
| `ImpersonateManager::getImpersonator()` | `LaravelImpersonate::get_impersonator(&session, &provider)` |
| `ImpersonateManager::getImpersonatorGuardName()` | `LaravelImpersonate::get_impersonator_guard_name(&session)` |
| `ImpersonateManager::getImpersonatorGuardUsingName()` | `LaravelImpersonate::get_impersonator_guard_using_name(&session)` |
| `ImpersonateManager::clear()` | `LaravelImpersonate::clear(&session)` |
| `Impersonate` trait (`canImpersonate`, `canBeImpersonated`) | `Impersonatable` trait (`can_impersonate`, `can_be_impersonated`) |
| `TakeImpersonation` / `LeaveImpersonation` events | `TakeImpersonation<U>` / `LeaveImpersonation<U>` |
| `Route::impersonate()` | `route.impersonate::<U, P>()` (`ImpersonateRouterExt`) |
| `impersonate.protect` middleware | `ProtectFromImpersonation::new()` |
| `can_impersonate()`, `can_be_impersonated($u)`, `is_impersonating()` | `can_impersonate(&auth)`, `can_be_impersonated(&auth, &u)`, `is_impersonating_user(&auth, &session)` |
| `MissingUserProvider` / `InvalidUserProvider` | `ImpersonateError::MissingUserProvider` / `ImpersonateError::InvalidUserProvider` |

## Deliberate differences from PHP

### 1. `POST` + CSRF routes instead of `GET` (`routes.http_method`)

`route.impersonate::<U, P>()` registers `POST /impersonate/take/{id}/{guard_name?}` and `POST /impersonate/leave` instead of `GET`. Replace `<a href="/impersonate/take/...">` links with `POST` forms containing a CSRF `_token` input (or fetch calls sending `X-CSRF-TOKEN`).

### 2. Handler-addressed routes instead of PHP route names (`routes.macro`)

`route.impersonate::<U, P>()` mounts the same paths (`/impersonate/take/{id}/{guard_name?}` and `/impersonate/leave`), addressed via the exported `take_handler` and `leave_handler` functions rather than PHP string route names (`impersonate`, `impersonate.leave`), because Laravel for Rust 0.7 identifies routes by handler function.

### 3. Policy, single-use grant, and credential checks enforced inside the manager (`manager.take.policy_enforcement`)

`ImpersonateManager::take` and `LaravelImpersonate::take` always reload authoritative actor/target records and enforce `can_impersonate()`, `can_be_impersonated()`, self-impersonation refusal, nested-impersonation refusal, session ID rotation, and atomic single-use restoration grants on every programmatic and HTTP call. In HTTP responses, `CannotBeImpersonated` returns `403 Forbidden`. Redirect safety validation runs in `ImpersonateConfig::validate()`, `get_take_redirect_to()`, `get_leave_redirect_to()`, and before identity switches in `take_handler` / `leave_handler`. On `leave`, the manager consumes the single-use grant, verifies the post-`take` session ID and impersonator credential digest in constant time, and fails closed if credentials changed, the session rotated out of band, or the impersonator was deleted.

### 4. JSON `403` and same-origin `back` in `ProtectFromImpersonation` (`middleware.protect_from_impersonation`)

`ProtectFromImpersonation` redirects browser requests back after validating that `Referer` or `_previous.url` matches `app.url`'s origin (falling back to `"/"`), returns `403 Forbidden` for JSON requests (`request.expects_json()`), and also blocks sessions containing partial or corrupted impersonation keys.

### 5. Login and logout events and Rust service-provider wiring (`listener.clear_on_login_logout`, `service_provider.*`)

Laravel for Rust emits `laravel::auth::events::LoggedIn` and `laravel::auth::events::LoggedOut` from `Auth::login`, `Auth::attempt`, and `logout`, uses typed container resolution (`ImpersonateServiceProvider` + `container::resolve::<LaravelImpersonate>()`) instead of a string `'impersonate'` facade alias or published PHP config file, and does not provide `quietLogin` / `quietLogout` hooks on its session guard. As a result, a successful `take` or `leave` also emits `LoggedIn` (not `LoggedOut`, a difference from PHP, which suppresses auth events via `quietLogin` and `quietLogout`).

Register `ImpersonateServiceProvider::new().with_provider::<Users>()` with the same provider as `auth.session::<Users>()`. The package listens for `LoggedIn`, `LoggedOut` and `CurrentDeviceLoggedOut` on web requests. A normal login ends impersonation even for the same user. The package ignores its own login during take and leave. Keep `on_real_login` and `on_real_logout` for custom authentication. Without a provider binding, the middleware checks session changes but cannot subscribe to typed events.

### 6. Helper functions instead of Blade directives (`blade.directives`)

Laravel for Rust does not run PHP's Blade compiler. Pass the booleans returned by `can_impersonate(&auth)`, `can_be_impersonated(&auth, &target)`, and `is_impersonating_user(&auth, &session)` into your view context or handler logic.

## Migration traps

- **Server-side session driver required:** Laravel for Rust defaults to `SESSION_DRIVER=cookie`. Set `SESSION_DRIVER` to `file`, `database`, `redis`, or `memory` (in tests); `cookie` is rejected with `UnsupportedSessionDriver`.
- **Register `ImpersonateServiceProvider`:** Built-in routes and `ProtectFromImpersonation` fail closed with `500` if `ImpersonateServiceProvider` is not registered, rather than silently falling back to default session keys or unshared grant stores.
- **Standard login/logout hooks:** Register `ImpersonateServiceProvider::new().with_provider::<Users>()` with the same provider as `auth.session::<Users>()`. The package listens for `LoggedIn`, `LoggedOut` and `CurrentDeviceLoggedOut` on web requests. A normal login ends impersonation even for the same user. The package ignores its own login during take and leave. Keep `on_real_login` and `on_real_logout` for custom authentication. Without a provider binding, the middleware checks session changes but cannot subscribe to typed events.
- **Single session guard in `laravel-rust` 0.7:** `laravel-rust` 0.7 registers one session guard (`_auth.web`). The adapter fails closed with `MissingUserProvider` if a route passes an unrecognized guard name. Applications that need multiple distinct session guards can use `laravel-rust-impersonate-core` directly.
- **Strict redirect validation:** External URLs (`https://other.example`) and protocol-relative paths (`//other.example`) are rejected by `ImpersonateConfig::validate()` and `parse_redirect_target`. Use relative paths starting with `/` or register allowed route names in `NamedRouteTable`.
