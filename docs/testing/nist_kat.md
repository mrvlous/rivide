<!--
SPDX-License-Identifier: MIT

Rivide Post-Quantum Cryptography Library
Copyright (C) 2026 Moh. Ananda Firmansyah Putra
-->

# Testing: NIST Known Answer Test (KAT) & Official ACVP Validation

Documentation for the deterministic validation framework against official NIST cryptographic test vectors.

## 1. Execution

```bash
make kat
# or
./build/rivide_kat_tests
```

## 2. KAT Test Vectors Validated

1. **SHA3-256 KAT**: Exact NIST FIPS 202 message digest verification across standard test vector sets (`test_kat_sha3.c`).
2. **SHA3-512 KAT**: Exact NIST FIPS 202 512-bit message digest validation (`test_kat_sha3.c`).
3. **SHAKE-128 KAT**: Variable-length extendable-output function (XOF) validation (`test_kat_sha3.c`).
4. **SHAKE-256 KAT**: Variable-length XOF validation (`test_kat_sha3.c`).
5. **ML-KEM-768 ACVP KAT**: Official NIST ACVP (`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`) deterministic keygen, encapsulation, decapsulation, and negative `encapsulationKeyCheck` / `decapsulationKeyCheck` validation (`test_kat_ml_kem.c`).
6. **ML-KEM-1024 ACVP KAT**: Official NIST ACVP deterministic keygen, encapsulation, decapsulation, and negative key-check validation for Category 5 (`test_kat_ml_kem.c`).
7. **ML-DSA-65 ACVP KAT**: Official NIST ACVP (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`) deterministic keygen, pure empty-context deterministic signing, and negative signature verification (`test_kat_ml_dsa.c`).
8. **ML-DSA-87 ACVP KAT**: Official NIST ACVP deterministic keygen, pure empty-context deterministic signing, and negative signature verification for Category 5 (`test_kat_ml_dsa.c`).

## 3. ACVP Vector Format & Deterministic Execution

All PQC vectors in [`tests/kat/vectors/`](../../tests/kat/vectors/) are extracted directly from the official **`usnistgov/ACVP-Server`** (`vsId 42`) JSON suites (`acvp_ml_kem_vectors.h`, `acvp_ml_dsa_vectors.h`).

Each test case:
- Injects fixed ACVP entropy seeds (`d`, `z`, `m`, or `seed`) through `rivide_set_rng_callback` via `kat_rng_seed()` and restores the OS CSPRNG via `kat_rng_reset()` afterward.
- Verifies compact outputs (shared secrets) byte-for-byte and verifies large outputs (`pk`, `sk`, `ct`, `sig`) against pre-computed `SHA3-256` digests to keep the repository lightweight.
- Includes official negative ACVP vectors confirming invalid encapsulation/decapsulation keys and invalid signatures are rejected.
