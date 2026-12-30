# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). This package follows the Bowerbird
versioning rules: while the version is `0.x`, a minor release may break, a patch release does not.

## [Unreleased]

### Changed

- Clarified that changing the session ID yourself during impersonation signs the user out.

## [0.5.0] - 2026-12-30

### Changed

- **Breaking:** Ordinary login and logout events now end impersonation immediately.

### Migration from 0.4

Before, applications called the cleanup hook after a normal login. After upgrading,
let the package handle those events. Finish active impersonations before upgrading.

Register `ImpersonateServiceProvider::new().with_provider::<Users>()` with the same provider as `auth.session::<Users>()`. The package listens for `LoggedIn`, `LoggedOut` and `CurrentDeviceLoggedOut` on web requests. A normal login ends impersonation even for the same user. The package ignores its own login during take and leave. Keep `on_real_login` and `on_real_logout` for custom authentication. Without a provider binding, the middleware checks session changes but cannot subscribe to typed events.

## [0.4.1] - 2026-12-29

### Changed

- Updated documentation and `parity.toml` to reflect that Laravel for Rust dispatches `auth::events::LoggedIn` and `LoggedOut` (with successful `take` and `leave` emitting `LoggedIn` and no `LoggedOut`), explain why `on_real_login` and `on_real_logout` remain explicit hooks, and warn against clearing impersonation from a `LoggedIn` listener.
- Added integration test coverage verifying the exact framework auth and impersonation events emitted during login, `take`, `leave`, and logout.

## [0.4.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-impersonate = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-impersonate = "0.4"
```

If you use only `laravel-rust-impersonate-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-impersonate = "0.2"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-impersonate = "0.3"
```

If you use only `laravel-rust-impersonate-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-impersonate = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-impersonate = "0.2"
```

If you use only `laravel-rust-impersonate-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

### Added

- Framework-free core crate `laravel-rust-impersonate-core` porting `lab404/laravel-impersonate` 1.7.8: `ImpersonateManager`, `Impersonatable` policy and lifecycle trait, multi-guard switching, atomic single-use `GrantStore` (`InMemoryGrantStore` default), post-`take` session-ID and constant-time credential binding, remember-me cookie preservation, safe redirect validation, and redacted `TakeImpersonation` / `LeaveImpersonation` events with `ImpersonationAuditEvent`.
- Laravel for Rust 0.3 adapter crate `laravel-rust-impersonate`: `LaravelImpersonate`, `ImpersonateServiceProvider` (with optional `with_provider::<P>()` and custom `GrantStore`), `POST` + CSRF `Router::impersonate::<U, P>()` routes (`take_handler` / `leave_handler`), `ProtectFromImpersonation` middleware, encrypted remember-me cookie session storage via `APP_KEY`, server-side session driver enforcement (rejecting the stateless `cookie` driver), and helper predicates.
- Deterministic PHP 8.5 conformance oracle generating 54 fixtures across 4 files, full 45-ability `parity.toml` matrix, threat model, user documentation, and 4 libFuzzer targets (`parse_redirect_target`, `parse_cookie_header`, `session_state_leave`, `parse_auth_id`).
