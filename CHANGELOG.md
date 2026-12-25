# Changelog

## 0.3.1 — Windows portability and integrity hardening

- Fixed the Windows Python 3.12/3.14 manifest false-positive mutation error by comparing each metadata API against its own before/after snapshot and retaining path-versus-handle identity and size checks.
- Fixed tests leaking SQLite handles on Windows; all connection handles now close even when an assertion fails.
- Hardened directory and ZIP inventories against nonportable Windows names, Unicode aliases, file/directory collisions, reparse points, silent directory enumeration failures and malformed directory members.
- Validated SQLite schema before use, serialized concurrent initialization, prevented an already-opened store from silently recreating a missing database, and preserved existing v1 journals.
- Aligned state and wrapper nesting and export/import size budgets; rejected invalid Unicode, null restore revisions and mutable input inconsistencies.
- Made new export/capsule publication atomic and no-overwrite on hard-link-capable local filesystems; UTF-8 JSON CLI output and installed RunLedger version information.
- Added focused regression coverage without removing existing tests. Cross-platform CI still exercises Windows, macOS and Linux on Python 3.10/3.12/3.14.
