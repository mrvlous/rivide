<!--
SPDX-License-Identifier: MIT

Rivide Post-Quantum Cryptography Library
Copyright (C) 2026 Moh. Ananda Firmansyah Putra
-->

## Description
Provide a concise summary of the changes made and the motivation behind them.

## Type of Change
- [ ] Bug fix (non-breaking change which fixes an issue)
- [ ] New feature (non-breaking change which adds functionality)
- [ ] Performance optimization / Constant-time enhancement
- [ ] Documentation update
- [ ] Refactoring / Code cleanup

## Verification Checklist
- [ ] Code compiles cleanly under `-Wall -Wextra -Wpedantic -Werror`
- [ ] `make check-format` passes without any formatting errors
- [ ] `make test`, `make kat`, and `make sanitize` pass with 0 failures/violations
- [ ] `make timing` Dudect constant-time suite passes (when touching crypto/utils)
- [ ] `make lint` static analysis completes without errors
- [ ] Added or updated documentation in `docs/` where applicable
- [ ] License comment headers are included in all new files
