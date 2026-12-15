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

### 2. Policy and credential checks enforced inside the manager (`manager.take.policy_enforcement`)

`ImpersonateManager::take` and `LaravelImpersonate::take` always enforce `can_impersonate()`, `can_be_impersonated()`, actor identity match, self-impersonation refusal, nested-impersonation refusal, and session ID rotation on every programmatic and HTTP call. In HTTP responses, `CannotBeImpersonated` returns `403 Forbidden`. On `leave`, the manager verifies the impersonator's credential digest in constant time and fails closed if the impersonator's password hash changed or their record was deleted.

### 3. Helper functions instead of Blade directives (`blade.directives`)

Laravel for Rust does not run PHP's Blade compiler. Pass the booleans returned by `can_impersonate(&auth)`, `can_be_impersonated(&auth, &target)`, and `is_impersonating_user(&auth, &session)` into your view context or handler logic.

## Migration traps

- **Standard login/logout listeners:** Laravel for Rust 0.3 does not fire built-in `Login`/`Logout` events. Call `on_real_login(&session)` and `on_real_logout(&session)` in your login and logout handlers to clear impersonation metadata.
- **Single session guard in `laravel-rust` 0.3:** `laravel-rust` 0.3 registers one session guard (`_auth.web`). The adapter fails closed with `MissingUserProvider` if a route passes an unrecognized guard name. Applications that need multiple distinct session guards can use `laravel-rust-impersonate-core` directly.
- **Strict redirect validation:** External URLs (`https://other.example`) and protocol-relative paths (`//other.example`) are rejected by `parse_redirect_target`. Use relative paths starting with `/` or register allowed route names in `NamedRouteTable`.
