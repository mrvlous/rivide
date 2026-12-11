<!--
SPDX-License-Identifier: MIT

Rivide Post-Quantum Cryptography Library
Copyright (C) 2026 Moh. Ananda Firmansyah Putra
-->

# Testing: Automated Unit Testing & Differential Verification Framework

Documentation for the unit test suite, assertion harness, and differential testing against NIST reference implementations in **Rivide**.

## 1. Execution

```bash
make test
```

Or via CTest:

```bash
cd build && ctest --output-on-failure
```

## 2. Test Suite Coverage

- **`test_ml_kem.c`**: KeyGen, encapsulation, decapsulation roundtrip, secret key and public key canonical coefficient validation ($\ge 3329$, including embedded public key), FIPS 203 Section 7.3 embedded public-key digest consistency ($H(\text{pk})$) validation, and implicit rejection validation on corrupted ciphertexts across ML-KEM-768 and ML-KEM-1024.
- **`test_ml_dsa.c`**: KeyGen, signing, verification roundtrip, secret key vector bounds validation ($[-\eta, \eta]$), buffer capacity checks, signature length validation, NULL pointer guards, empty message roundtrip, and boundary bit-flip fuzzing across ML-DSA-65 and ML-DSA-87.
- **`test_ntt.c`**: Forward and inverse NTT invertibility, SIMD vector operations (`rivide_simd_poly_*` addition, subtraction, pointwise Montgomery multiplication with non-positive modulus defensive bounds), modular reductions, internal polynomial arithmetic, and defensive compression and rounding parameter bounds.
- **`test_sha3.c`**: Known NIST test vectors for empty SHA3-256 and SHA3-512, incremental absorption and squeezing for SHAKE-128 and SHAKE-256, Keccak-f[1600] NULL state resilience, Keccak sponge state transition invariants, and defensive NULL input parameter zeroization checks.
- **`test_aes_gcm.c`**: Known NIST vectors for AES-128/256-GCM, in-place processing, partial overlap rejection, boundary length validation, AES key cleanse NULL safety, and AES block encryption and GCM mode invalid round and NULL pointer resilience.
- **`test_mem.c`**: Constant-time memory comparison (`rivide_ct_memcmp`), conditional selection (`rivide_ct_select` with negative and non-zero selector bounds), zeroization barriers, OS CSPRNG entropy bounds, and callback lifecycle reset verification.

## 3. Differential Testing Methodology

Rivide utilizes differential fuzzing and cross-testing against the official NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) reference C implementations:
1. **Identical Seed Determinism**: Both implementations are seeded with identical 32-byte pseudo-entropy buffers.
2. **Intermediate State Differential Check**: Verifies that polynomial vectors, matrix expansions $\mathbf{A}$, CBD error distributions, NTT transformations, and packing formats match byte-for-byte at every cryptographic stage.
3. **Implicit Rejection Invariant**: Asserts that decapsulating a modified ciphertext produces identical pseudorandom fallback keys $K = \text{SHAKE256}(z \mathbin{\Vert} c)$ across implementations.
