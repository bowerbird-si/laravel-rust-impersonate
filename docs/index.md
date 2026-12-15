# laravel-rust-impersonate

Rust port of [`lab404/laravel-impersonate`](https://github.com/404labfr/laravel-impersonate): user impersonation with policy hooks, guard switching, events, routes, and protection middleware.

The package ships a framework-free core crate (`laravel-rust-impersonate-core`) for multi-guard session management and a Laravel for Rust 0.3 adapter (`laravel-rust-impersonate`) wired into `Auth`, `Session`, `Event`, `Router`, and `PreventRequestForgery`.

| If you want to… | Read |
| --- | --- |
| Install the package and wire impersonation routes | [Getting started](getting-started.md) |
| Configure session keys, default guard, and redirects | [Configuration](configuration.md) |
| Follow end-to-end recipes for forms, protection, auditing, and multi-guard core usage | [Cookbook](cookbook.md) |
| Map PHP config keys, methods, routes, and directives to Rust | [Migrating from PHP](migrating-from-php.md) |
| Diagnose HTTP status codes, CSRF rejections, and error variants | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, credential binding, and application responsibilities | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of every deliberate difference from the PHP package.

Community package, not affiliated with Laravel.
