# Conformance oracle

This directory holds the PHP 8.5 oracle for `lab404/laravel-impersonate` 1.7.8 (`0008a39da8914cc946b6a5ed211230708ee736b3`).

## Layout

- `php/composer.json` and `php/composer.lock`: pins `lab404/laravel-impersonate` 1.7.8 and `laravel/framework` 13.
- `php/generate.php`: boots a deterministic in-memory Laravel application with `ImpersonateServiceProvider` and runs every scenario against synthetic users (`*@example.test`).
- `generate.sh`: runs `composer install` and `php generate.php`.
- `fixtures/`: generated JSON fixtures and `manifest.json` provenance. Never edit these files by hand.

## Fixture counting rule

`[fixtures] count` in `parity.toml` equals `total_cases` in `fixtures/manifest.json`: the sum of entries in each fixture file's top-level `cases` array across:

- `config-defaults.json`
- `manager-flows.json`
- `controller-and-middleware.json`
- `model-and-helpers.json`

## Regenerating

```sh
scripts/kit parity regenerate
scripts/kit parity check
```
