<!--
SPDX-License-Identifier: MIT

Rivide Post-Quantum Cryptography Library
Copyright (C) 2026 Moh. Ananda Firmansyah Putra
-->

# Contributing to Rivide

Thank you for your interest in contributing to **Rivide**! We welcome bug reports, cryptographic review, tests, documentation improvements, and pull requests.

> **Security Vulnerabilities**: Please do **not** report security issues through public GitHub issues. Follow our responsible disclosure process in [`.github/SECURITY.md`](.github/SECURITY.md) or open a private [GitHub Security Advisory](https://github.com/mrvlous/rivide/security/advisories/new).

## Quick Setup & Verification

1. **Prerequisites & Build Guide**: See [Development Environment Setup](docs/contributing/setup.md) and [Building and Tooling](docs/contributing/build.md).
2. **Coding & Memory Invariants**: Review [Coding Style & Memory Standards](docs/contributing/style.md) before writing code:
   - Pure ISO C99 (`-std=c99 -Wall -Wextra -Wpedantic -Werror -fno-strict-aliasing`).
   - Zero dynamic heap allocation (`0 malloc`) inside `src/`.
   - Constant-time execution for secret-dependent paths (`rivide_ct_memcmp`, `rivide_ct_select`) and explicit zeroization (`rivide_cleanse`).
   - Include the MIT SPDX header in every new source, header, script, and documentation file.
3. **Required Checks Before Opening a PR**:
   ```bash
   make check-format
   make test
   make kat
   make sanitize
   make lint
   ```
   If your change touches bindings, also run `make node-test` and `make rust-test` (plus `cargo clippy --all-targets -- -D warnings` inside `bindings/rust/`).

## Commit Style

Rivide uses Conventional Commits with concise imperative descriptions:

- `fix(ml-kem): ...`
- `test(kat): ...`
- `docs(security): ...`
- `ci(workflow): ...`
- `refactor(ml-dsa): ...`

Keep fixes, tests, and documentation updates in focused, atomic commits where practical.
