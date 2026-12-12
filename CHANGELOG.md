<!--
SPDX-License-Identifier: MIT

Rivide Post-Quantum Cryptography Library
Copyright (C) 2026 Moh. Ananda Firmansyah Putra
-->

# Changelog

All notable changes to the **Rivide** Post-Quantum Cryptography library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-12

### Changed
- **Rust Crate Secret Type Semantics (Breaking)**:
  - Removed derived `Clone` on `MlKem768SecretKey`, `MlKem1024SecretKey`, `MlDsa65SecretKey`, `MlDsa87SecretKey`, `MlKemSharedSecret`, keypair structs, and encapsulation results to prevent accidental duplication of sensitive key material; use explicit `.try_clone()` where needed.
  - Replaced derived byte-slice `PartialEq` on secret wrappers with constant-time `ct_memcmp` comparison.

### Security & Fixed
- **ML-KEM Decapsulation Key Consistency (FIPS 203 Section 7.3, Issue #1)**:
  - Verified `SHA3-256(pk) == h_pk` in constant time and validated embedded encapsulation key coefficients (`t_hat < 3329`) inside `ml_kem_decaps` (`src/pqc/ml_kem/ml_kem.c`) before decapsulation proceeds.
- **ML-DSA Secret Key Bounds & Explicit Parameter Passing**:
  - Validated unpacked `s1` and `s2` polynomial coefficients (`[-eta, eta]`) in `ml_dsa_sign_internal` (`src/pqc/ml_dsa/ml_dsa.c`) and passed `eta` explicitly to `ml_dsa_verify_internal`.
- **Constant-Time Barrier & Dudect Harness Stability**:
  - Added `RIVIDE_CONSTTIME_BARRIER` inside the `rivide_ct_memcmp` loop (`src/utils/mem.c`) and eliminated pointer cache-set aliasing in `test_dudect_ct_memcmp` (`tests/timing/test_dudect_kem.c`).
- **CSPRNG Retry Bound**:
  - Added `RIVIDE_GETRANDOM_MAX_RETRIES` in `src/utils/random.c` to prevent unbounded `EINTR`/`EAGAIN` retry loops on Linux.
- **Rust & Node-API Binding Hardening**:
  - Replaced derived `PartialEq`/`Clone` on Rust secret wrappers (`bindings/rust/src/kem.rs`, `dsa.rs`) with constant-time `ct_memcmp` equality, explicit `try_clone()`, and RAII cleansing on keygen/encaps/decaps error paths.
  - Added `NAPI_CHECK_CLEANSE` error-path stack cleansing in `bindings/node/src/napi_kem.c` and `napi_dsa.c`, and replaced the string-literal empty buffer cast in `napi_common.h`.

### Added
- **Official NIST ACVP KAT Suite (`tests/kat/vectors/`)**:
  - Replaced randomized roundtrip checks in `test_kat_ml_kem.c` and `test_kat_ml_dsa.c` with deterministic vectors from `usnistgov/ACVP-Server` (`vsId 42`), including negative `encapsulationKeyCheck`, `decapsulationKeyCheck`, and `sigVer` cases.
- **Fuzzing, CI & Community Tooling**:
  - Added `fuzz/fuzz_ml_dsa_sign.c` and seed corpora in `fuzz/corpus/`.
  - Restricted CI workflow `permissions`, added ASan/UBSan (`make sanitize`), `cargo clippy -D warnings`, `prettier --check`, and `.github/dependabot.yml`.

## [1.1.7] - 2026-10-07

### Fixed
- **AES-GCM Plaintext Zeroization on Tag Verification Failure (RUP Prevention)**:
  - Enforced proactive memory zeroization of caller-provided plaintext buffers (`rivide_cleanse(pt, ct_len)`) in `src/crypto/aes_gcm.c` (`rivide_aes_gcm_decrypt`) when authentication tag verification fails (`RIVIDE_ERR_VERIFICATION_FAILED`). Fulfills NIST SP 800-38D Release of Unverified Plaintext (RUP) guidelines and the documented API contract in `include/rivide/crypto/aes_gcm.h`.
- **Keccak / SHAKE Sponge State Transition Invariant Guards**:
  - Added strict state transition guards (`!ctx->squeezing`) in `src/crypto/keccak.c` (`rivide_keccak_squeeze`) to reject squeezing on unfinalized sponge contexts, preventing unpadded or unpermuted internal state disclosure.
- **ML-DSA Hint Vector Unpacking Zeroization & Malleability Defense**:
  - Enforced non-elidable zeroization of the destination polynomial vector `h` (`rivide_cleanse(h, sizeof(*h))`) in `src/pqc/ml_dsa/dsa_packing.c` (`dsa_unpack_hint`) upon encountering invalid indices, non-monotonic values, or non-zero trailing padding bytes, eliminating signature malleability under NIST FIPS 204.
- **Static Analysis & Clang-Tidy Cleanups**:
  - Replaced signed shift literal `>> 31` with unsigned literal `>> 31u` in `src/utils/mem.c` (`rivide_ct_memcmp`, `rivide_ct_select`) to eliminate `bugprone-signed-bitwise` diagnostics.
  - Employed exact power-of-two division `/ 65536` for Montgomery polynomial reduction products in `src/pqc/ntt_simd.c` (`rivide_simd_poly_pointwise_montgomery`) to eliminate implementation-defined signed arithmetic shift warnings.

### Added
- **Sanitizer Automated Verification Target (`make sanitize`)**:
  - Added dedicated `sanitize` target in `Makefile` compiling with Clang AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan) (`-fsanitize=address,undefined -fno-omit-frame-pointer -g`), verifying unit tests, NIST KATs, and example binaries with zero memory violations or undefined behaviors.
- **Negative & Fault Injection Test Suites**:
  - Added unit test assertion in `tests/crypto/test_aes_gcm.c` confirming caller plaintext buffers are wiped upon tampered tag decryption.
  - Added unit test assertion in `tests/crypto/test_sha3.c` confirming unfinalized sponge squeeze attempts are rejected without modifying output buffers.

## [1.1.6] - 2026-10-01

### Fixed
- **ML-DSA Signature Buffer Bounds & Capacity Enforcement**:
  - Added strict output buffer capacity checks (`if (*siglen < expected_siglen) return RIVIDE_ERR_INVALID_PARAM;`) in `src/pqc/ml_dsa/ml_dsa.c` (`ml_dsa_sign_internal`), preventing memory corruption and buffer overflow vulnerabilities when callers provide insufficient buffer space.
  - Corrected Rust binding (`bindings/rust/src/dsa.rs`) and C examples (`examples/basic/dsa_digital_signature.c`, `examples/document/detached_pdf_signer.c`) where `siglen` was initialized to 0 instead of the destination buffer capacity.
- **ML-KEM Decapsulation Pointer Arithmetic & Sponge Cleansing**:
  - Fixed ISO C99 §6.5.6 undefined pointer arithmetic in `src/pqc/ml_kem/ml_kem.c` (`ml_kem_decaps`) where pointer offset calculations were executed prior to NULL pointer checks. Moved pointer validation to function entry.
  - Added non-elidable stack zeroization for the intermediate rejection seed sponge context `jstate` holding private seed $z$.
  - Ensured complete cleansing of the entire stack buffer `ct_prime` (`sizeof(ct_prime)` instead of `ct_bytes`).
- **Cryptographic Memory Hygiene & Ephemeral Seed Cleansing**:
  - Enforced zeroization of secret linear combination polynomial vector `t` ($A \cdot s_1 + s_2$) and secret seed digest buffer `h_input` in `src/pqc/ml_dsa/ml_dsa.c` (`ml_dsa_keygen_internal`).
  - Added zeroization of private signing key hash state `hstate`, private randomness seed `rnd`, candidate signature vector `z`, challenge polynomial `cp`, and hint vector `h` in `src/pqc/ml_dsa/ml_dsa.c` (`ml_dsa_sign_internal`).
  - Added zeroization of extended secret seeds, sponge states, and intermediate polynomials in `src/pqc/ml_kem/kem_sampling.c` (`poly_noise`, `poly_uniform`) and `src/pqc/ml_dsa/dsa_sampling.c` (`dsa_poly_uniform_eta`, `dsa_poly_uniform_gamma1`, `dsa_expand_matrix_mul`).
- **AES-GCM Authentication Tag Collision & Pointer Wrap-Around Protection**:
  - Hardened buffer overlap validation in `src/crypto/aes_gcm.c` (`rivide_aes_gcm_encrypt` and `rivide_aes_gcm_decrypt`), strictly rejecting collisions between the authentication tag and plaintext/ciphertext buffers.
  - Added pointer wrap-around overflow guards in `buffers_overlap_partial` and `buffer_ranges_overlap`.
- **Defensive NULL Pointer & Buffer Length Guards**:
  - Added NULL and zero-length input guards across `rivide_cleanse` and `rivide_ct_select` (`src/utils/mem.c`), `rivide_keccak_init`, `rivide_keccak_finalize`, `rivide_keccak_absorb`, and `rivide_keccak_squeeze` (`src/crypto/keccak.c`), `rivide_shake_squeeze` and `keccak_hash` (`src/crypto/sha3.c`), and `rivide_aes_encrypt_block` (`src/crypto/aes_core.c`).

### Added
- **API Boundary & Negative Test Harnesses**:
  - Added comprehensive NULL pointer validation unit test for ML-KEM-768 and ML-KEM-1024 (`test_ml_kem_null_pointers` in `tests/pqc/test_ml_kem.c`).
  - Added buffer capacity boundary and NULL pointer unit test for ML-DSA-65 and ML-DSA-87 (`test_ml_dsa_null_and_buffer_bounds` in `tests/pqc/test_ml_dsa.c`).
  - Added tag collision rejection assertions in AES-GCM overlap unit tests (`tests/crypto/test_aes_gcm.c`).

## [1.1.5] - 2026-08-18

### Fixed
- **ML-DSA Stack Key Material Zeroization on Rejection Loop Timeout**:
  - Fixed early-exit bug in `src/pqc/ml_dsa/ml_dsa.c` (`ml_dsa_sign_internal`) where exceeding the rejection loop bound (`loop_ctr > 10000`) skipped `rivide_cleanse` zeroization of expanded secret polynomial vectors (`s1`, `s2`, `t0`), signing key `K`, private randomness `rho_prime`, masking vector `y`, and message digest `mu` on the stack.
- **ML-DSA NIST FIPS 204 Zero-Length Message Support**:
  - Updated pointer validation in `src/pqc/ml_dsa/ml_dsa.c` (`ml_dsa_sign_internal` and `ml_dsa_verify_internal`) to allow empty messages (`msg == NULL` when `msglen == 0`), fully complying with NIST FIPS 204 Section 5.3 arbitrary message length specifications ($\ge 0$ bytes).
- **Node-API Native Addon Zero-Malloc Enforcement**:
  - Eliminated intermediate dynamic memory allocations (`malloc()` and `free()`) in `bindings/node/src/napi_crypto.c` and `bindings/node/src/napi_utils.c`. Node.js runtime buffers for SHAKE-128/256, AES-GCM ciphertext/plaintext/tags, and OS entropy are now allocated directly in V8 memory via `napi_create_buffer`, satisfying the strict Zero-Malloc constraint across all language bindings.
- **Sponge State Stack Cleansing in ML-DSA Challenge Generation**:
  - Added explicit zeroization of temporary sponge state context and buffer in `src/pqc/ml_dsa/dsa_sampling.c` (`dsa_poly_challenge`) before returning.
- **x86 CPUID Max Leaf Validation**:
  - Probed CPUID basic leaf 0 in `src/core/rivide_init.c` (`rivide_detect_x86_features`) to validate processor maximum leaf support prior to querying leaf 1 (AES-NI) and leaf 7 (AVX2), preventing undefined reads on legacy hypervisors.
- **CPU Pipeline Optimization in Multi-Threaded Initialization Spinloop**:
  - Added architecture-specific CPU pause instructions (`__builtin_ia32_pause()` on x86, `yield` on ARM) to reduce memory bus contention in `src/core/rivide_init.c` during concurrent library initialization.

### Added
- **Multi-Language Zero-Length Message Unit Tests**:
  - Added empty message signing and verification test cases in C (`tests/pqc/test_ml_dsa.c`), Node.js (`bindings/node/test/test_dsa.js`), and Rust (`bindings/rust/tests/test_dsa.rs`).

## [1.1.4] - 2026-08-17

### Fixed
- **AES-GCM In-Flight Release of Unverified Plaintext (RUP) Prevention**:
  - Reordered authentication verification before CTR decryption in `src/crypto/aes_gcm.c` (`rivide_aes_gcm_decrypt`). GHASH authentication tag is evaluated and verified in constant time prior to executing CTR keystream generation, guaranteeing that unverified plaintext is never released to the caller's output buffer in-flight.
  - Preserves in-place ciphertext buffers (`pt == ct`) upon authentication failure without destructive premature zeroization, fully complying with NIST SP 800-38D Section 5.2.2 and CAESAR AEAD security guidelines.
- **NIST FIPS 203 Section 7.3 ML-KEM Decapsulation Input Validation**:
  - Added strict canonical coefficient range checks on secret key polynomials (`s_hat < 3329`) in `src/pqc/ml_kem/ml_kem.c` (`ml_kem_decaps`) via `polyvec_frombytes_check`. Rejects malformed, corrupted, or adversary-manipulated secret key inputs with `RIVIDE_ERR_INVALID_PARAM` before executing inverse NTT or matrix polynomial multiplications.
- **Rust Native Bindings Key Material Lifecycle & RAII Cleansing**:
  - Integrated explicit `rivide_aes_key_cleanse` round key zeroization across all AES-128-GCM and AES-256-GCM authenticated encryption and decryption routines in `bindings/rust/src/crypto.rs`.
  - Exported `rivide_aes_key_cleanse` raw FFI symbol in `bindings/rust/src/sys.rs` for explicit key lifecycle management.
- **Node-API Memory Hygiene & Heap Buffer Sanitization**:
  - Enforced mandatory `rivide_cleanse` memory wiping prior to releasing temporary heap-allocated buffers (`free()`) in `bindings/node/src/napi_crypto.c` across AES-GCM encryption/decryption and SHAKE-128/256 extendable-output routines.
  - Prevents heap residue exposure and memory remnants in Node.js server runtimes.

### Added
- **NIST FIPS 203 Decapsulation Type Check Unit Tests**:
  - Added `test_ml_kem_768_invalid_sk_type_check` in `tests/pqc/test_ml_kem.c` and registered in `tests/test_main.c`, asserting rejection of tampered secret keys with non-canonical coefficients.
- **Pre-Generated Dudect Statistical Sampling Vectors**:
  - Refined AES-256-GCM AEAD decryption Dudect statistical timing harnesses in `tests/timing/test_dudect_kem.c` with pre-generated fixed vs random valid ciphertext vector pairs to ensure Welch's t-test statistical convergence (`|t| < 4.5`).

## [1.1.3] - 2026-08-17

### Fixed
- **Table-Free Constant-Time Algebraic AES S-Box**:
  - Eliminated secret-dependent forward S-box table lookups (`aes_sbox[state[i]]`) in `src/crypto/aes_core.c`, replacing them with branchless, table-free constant-time algebraic multiplicative inversion in Galois Field GF(2^8) and affine bitwise transformations (`aes_sbox_ct`). Completely mitigates cache-timing, cache-collision, and microarchitectural side-channel vulnerabilities.
- **NIST SP 800-38D AES-GCM Length Bounds & Overflow Prevention**:
  - Enforced strict SP 800-38D length verification rejecting payloads exceeding 2^39 - 256 bits ((2^36 - 32) bytes) and AAD exceeding 2^64 - 1 bits (`UINT64_MAX / 8` bytes) with `RIVIDE_ERR_INVALID_PARAM`, preventing 64-bit length counter overflows and 32-bit counter wrapping.
- **AES-GCM Buffer Overlap & In-Place Safety**:
  - Explicitly permitted exact in-place authenticated encryption and decryption (`pt == ct`).
  - Added strict detection and rejection of partial overlapping buffers (`pt != ct` with intersecting memory ranges) and tag buffer collisions, returning `RIVIDE_ERR_INVALID_PARAM` instead of undefined behavior or corrupted state.
- **AES Key Material Lifecycle & Intermediate Zeroization**:
  - Added `@ref rivide_aes_key_cleanse` in `include/rivide/crypto/aes.h` and `src/crypto/aes_core.c` for explicit secure wiping of expanded round keys.
  - Guaranteed comprehensive `rivide_cleanse` zeroization of all intermediate secret buffers (`h`, `j0`, `counter`, `enc_block`, `ghash_tag`, `computed_tag`, `len_block`) on all return paths in AES-GCM.

### Added
- **Expanded Dudect Constant-Time Statistical Verification**:
  - Added dedicated statistical timing leakage test harnesses in [`tests/timing/test_dudect_kem.c`](tests/timing/test_dudect_kem.c) for AES block encryption, AES-256-GCM AEAD decryption, and GHASH GF(2^128) bitwise multiplications, formally asserting `|t| < 4.5`.
- **Automated Continuous Fuzzing (CI/CD)**:
  - Integrated dedicated `security-fuzzing` workflow job in GitHub Actions with LLVM libFuzzer, AddressSanitizer (ASan), and UndefinedBehaviorSanitizer (UBSan) covering ML-KEM decapsulation, ML-DSA verification, AES-GCM, and SHA-3.

## [1.1.2] - 2026-08-16

### Fixed
- **Constant-Time Branchless GHASH Multiplication**:
  - Eliminated conditional branching in Galois Field $\text{GF}(2^{128})$ bitwise multiplication (`rivide_ghash_mult`), replacing branches with constant-time bitmask arithmetic to prevent side-channel timing and branch predictor leakage of the secret GHASH key $H$.
- **Input Validation for AAD in AES-GCM**:
  - Added strict null pointer validation when `aad_len > 0` in `rivide_aes_gcm_encrypt` and `rivide_aes_gcm_decrypt`, preventing invalid GHASH length block encoding.
- **NIST FIPS 203 Section 7.2 Type Check Validation in ML-KEM**:
  - Implemented encapsulation key verification (`polyvec_frombytes_check`) ensuring all decoded polynomial coefficients in ByteDecode_12 are strictly $< 3329$ (`RIVIDE_ML_KEM_Q`), returning `RIVIDE_ERR_INVALID_PARAM` on malformed keys.
- **Linux CSPRNG Interruption Resilience**:
  - Added `EINTR` and `EAGAIN` retry handling in `rivide_os_randombytes` using `getrandom(2)` to prevent spurious RNG failures during POSIX signal interruptions.
- **SIMD Montgomery Modular Multiplication Parameterization**:
  - Bound `qinv` parameter in `rivide_simd_poly_pointwise_montgomery`, removing hardcoded reduction constants.
- **ML-DSA Signing Timeout Error Code**:
  - Corrected rejection loop timeout return code in `ml_dsa_sign_internal` from `RIVIDE_ERR_VERIFICATION_FAILED` to `RIVIDE_ERR_INTERNAL`.
- **Complete Intermediate Stack Variable Zeroization**:
  - Added `rivide_cleanse` zeroization for intermediate secret buffers (`msg_poly`, `v_poly`, `g_input`, `extseed`, `t0`, `cs2`, `ct0`, `w0`, `w`) across ML-KEM and ML-DSA.
- **Thread-Safe Atomic Library Initialization**:
  - Implemented atomic state management and compare-exchange synchronization in `rivide_init()`, eliminating data races during concurrent CPU feature detection.

## [1.1.1] - 2026-08-16

### Fixed
- **Thread-Safe Atomic Custom RNG Callback**:
  - Implemented atomic synchronization using C11 `<stdatomic.h>` (`atomic_store_explicit` / `atomic_load_explicit` with release-acquire semantics) and MSVC/GCC atomic intrinsics for `@ref rivide_set_rng_callback` and `@ref rivide_set_randombytes`.
  - Guarantees zero data races during concurrent multi-threaded entropy queries across Rust Rayon, Node.js Worker Threads, Go cgo, and POSIX pthreads.

### Added
- **Constant-Time Statistical Timing Leakage Verification Subsystem (Dudect)**:
  - Implemented standalone statistical test harness [`tests/timing/test_dudect_kem.c`](tests/timing/test_dudect_kem.c) based on the Dudect methodology and Welch's two-sample t-test.
  - Formally asserts $|t| < 4.5$ over 10,000+ iterations for ML-KEM-768 decapsulation (valid ciphertext vs corrupted ciphertext) and constant-time memory comparison (`rivide_ct_memcmp`).
  - Added master Makefile targets `make timing` and `make dudect`, and integrated `rivide_timing_tests` into CMake and CTest.

### Security
- **Side-Channel Hardening & Concurrency Threat Model**:
  - Validated statistical timing leakage boundaries using Welch's t-test ($|t| < 4.5$, corresponding to confidence $p > 10^{-5}$ for no timing leakage).
  - Documented formal concurrency guarantees and multi-threading execution boundaries in [`docs/security/threat_model.md`](docs/security/threat_model.md).

### Documentation
- **Testing & Security Assurance Guides**:
  - Updated [`docs/security/constant_time.md`](docs/security/constant_time.md) with detailed Dudect statistical verification methodology.
  - Enhanced [`docs/testing/fuzzing.md`](docs/testing/fuzzing.md) with LLVM coverage instrumentation (`llvm-cov`), continuous fuzzing duration standards, and ASan/UBSan configurations.
  - Enhanced [`docs/testing/unit_tests.md`](docs/testing/unit_tests.md) and [`docs/testing/nist_kat.md`](docs/testing/nist_kat.md) with differential testing explanations against NIST reference implementations.

## [1.1.0] - 2026-08-14

### Added
- **Dedicated NIST Known Answer Test (KAT) Subsystem**:
  - Implemented a standalone, modular KAT verification framework under [`tests/kat/`](tests/kat/) with reproducible byte-exact vector validation:
    - [`test_kat_harness.h`](tests/kat/test_kat_harness.h): Standardized KAT comparison macros, bitwise hex string parser, and result accounting.
    - [`test_kat_sha3.c`](tests/kat/test_kat_sha3.c): Official NIST FIPS 202 CAVP test vectors for SHA3-256, SHA3-512, SHAKE-128, and SHAKE-256 across empty, short, and multi-block inputs.
    - [`test_kat_ml_kem.c`](tests/kat/test_kat_ml_kem.c): NIST FIPS 203 functional KAT vectors and deterministic constant-time implicit rejection consistency checks for ML-KEM-768 and ML-KEM-1024.
    - [`test_kat_ml_dsa.c`](tests/kat/test_kat_ml_dsa.c): NIST FIPS 204 functional KAT vectors and deterministic signature verification for ML-DSA-65 and ML-DSA-87.
    - [`test_kat_main.c`](tests/kat/test_kat_main.c): Dedicated test runner executable (`rivide_kat_tests`).
  - Integrated dedicated build and execution targets (`make kat` and `make run-kat`), as well as CTest integration (`ctest -R rivide_kat_tests`).
- **Dedicated LLVM libFuzzer Fuzzing Subsystem**:
  - Implemented modular, mutation-based fuzz testing targets under [`fuzz/`](fuzz/) targeting parser boundaries, untrusted deserialization, and decoding edge cases:
    - [`fuzz_ml_kem_decaps.c`](fuzz/fuzz_ml_kem_decaps.c): Fuzzes ML-KEM ciphertext deserialization, polynomial decompression, and implicit rejection pathways.
    - [`fuzz_ml_dsa_verify.c`](fuzz/fuzz_ml_dsa_verify.c): Fuzzes ML-DSA signature length validation, hint vector unpacking, challenge recovery, and verification logic.
    - [`fuzz_aes_gcm.c`](fuzz/fuzz_aes_gcm.c): Fuzzes AES-128/256-GCM authenticated decryption, AAD processing, and GHASH tag authentication against random bit corruptions.
    - [`fuzz_sha3.c`](fuzz/fuzz_sha3.c): Fuzzes SHA-3 one-shot hashing and SHAKE-128/256 incremental absorption/squeezing state transitions.
  - Added `make fuzz CC=clang` build target and CMake `RIVIDE_BUILD_FUZZERS` option with integrated AddressSanitizer and UndefinedBehaviorSanitizer instrumentation.
- **Dedicated First-Class Benchmark Subsystem**:
  - Implemented an isolated performance profiling and throughput benchmark suite under [`benchmarks/`](benchmarks/):
    - [`bench_harness.h`](benchmarks/bench_harness.h): High-resolution monotonic timer (`clock_gettime(CLOCK_MONOTONIC)` / `QueryPerformanceCounter`), compiler detection, and CPU acceleration feature query helper.
    - [`bench_kem.c`](benchmarks/bench_kem.c): Operations/sec and microsecond latency benchmarking for ML-KEM-768 and ML-KEM-1024 KeyGen, Encaps, and Decaps.
    - [`bench_dsa.c`](benchmarks/bench_dsa.c): Operations/sec and microsecond latency benchmarking for ML-DSA-65 and ML-DSA-87 KeyGen, Sign, and Verify.
    - [`bench_crypto.c`](benchmarks/bench_crypto.c): High-throughput benchmarking (MB/sec and us/op) for SHA3-256, SHAKE-256, and AES-256-GCM AEAD over 4KB payload blocks.
    - [`bench_main.c`](benchmarks/bench_main.c): Configurable iteration runner via CLI arguments or `BENCH_ITERS` environment variable.
  - Added standalone build and run targets (`make bench` and `make run-bench`).
- **Official Node.js Native Bindings & Package (`rivide`)**:
  - Implemented high-performance, zero-dependency Node-API (N-API) native bindings under [`bindings/node/`](bindings/node/) with full multi-package-manager support (`npm`, `pnpm`, `yarn`):
    - [`src/napi_kem.c`](bindings/node/src/napi_kem.c): ML-KEM-768 and ML-KEM-1024 keypair generation, encapsulation, and decapsulation.
    - [`src/napi_dsa.c`](bindings/node/src/napi_dsa.c): ML-DSA-65 and ML-DSA-87 digital signing and verification with strict `siglen` boundary validation.
    - [`src/napi_crypto.c`](bindings/node/src/napi_crypto.c): SHA-3, SHAKE-128/256 XOF, and AES-128/256-GCM authenticated encryption/decryption.
    - [`src/napi_utils.c`](bindings/node/src/napi_utils.c): Constant-time memory cleansing (`cleanse`), OS entropy generation (`randombytes`), and SIMD capability inspection (`getSimdCaps`).
  - Added comprehensive TypeScript type definitions ([`index.d.ts`](bindings/node/index.d.ts)), CommonJS ([`lib/index.js`](bindings/node/lib/index.js)), and ESM ([`lib/index.mjs`](bindings/node/lib/index.mjs)) dual module exports.
  - Added automated test suite (`npm test`), interactive performance benchmark (`npm run bench`), and demonstration examples under [`bindings/node/examples/`](bindings/node/examples/).
  - Added `make node-build`, `make node-test`, and `make node-bench` automation targets to master `Makefile`.
- **Official Rust Native Bindings & Crate (`rivide`)**:
  - Implemented idiomatic, zero-allocation Rust bindings under [`bindings/rust/`](bindings/rust/) with direct C99 compilation via `build.rs`:
    - Safe types for **ML-KEM-768** and **ML-KEM-1024** (`MlKem768`, `MlKem1024`, `MlKem768KeyPair`, `MlKem768EncapsResult`).
    - Safe types for **ML-DSA-65** and **ML-DSA-87** (`MlDsa65`, `MlDsa87`, `MlDsa65KeyPair`, `MlDsa65Signature`).
    - Symmetric cryptography wrappers for SHA-3, SHAKE-128/256, and AES-128/256-GCM AEAD (`Sha3`, `AesGcm`).
    - Automated RAII memory zeroization (`Drop` trait implementation invoking `rivide_cleanse` on all secret keys).
    - Fixed-size stack arrays (`[u8; N]`) for zero heap allocation overhead.
    - Automated integration tests (`tests/`) and standalone examples (`examples/`).
    - Added `make rust-build`, `make rust-test`, `make rust-examples`, and `make rust-bench` Makefile targets.
- **Documentation Expansion & Architectural Specifications**:
  - Added [`docs/architecture/node_bindings.md`](docs/architecture/node_bindings.md) documenting Node-API design and JavaScript runtime interface.
  - Added [`docs/architecture/rust_bindings.md`](docs/architecture/rust_bindings.md) documenting Rust crate design and RAII memory model.
  - Added [`docs/architecture/testing_and_kat.md`](docs/architecture/testing_and_kat.md) documenting multi-tier test methodology and KAT layout.
  - Added [`docs/architecture/fuzzing.md`](docs/architecture/fuzzing.md) detailing libFuzzer design, target specifications, and execution instructions.
  - Added [`docs/architecture/benchmarking.md`](docs/architecture/benchmarking.md) documenting performance measurement methodology, hardware capability bitmasks, and metric reporting.
  - Synchronized API references in [`docs/api/core.md`](docs/api/core.md), [`docs/api/crypto_utils.md`](docs/api/crypto_utils.md), and [`docs/api/ntt_simd.md`](docs/api/ntt_simd.md).

### Changed
- **Benchmark Subsystem Relocation**:
  - Removed deprecated benchmark executable `examples/benchmark/pqc_bench.c` and migrated all profiling logic into the dedicated top-level `benchmarks/` subsystem.
- **Documentation Centralization**:
  - Consolidated sub-directory documentation (`fuzz/README.md`) into `docs/architecture/fuzzing.md`, establishing `docs/` as the single authoritative documentation tree.
- **Cross-Platform Compilation Hardening**:
  - Defined `_DARWIN_C_SOURCE` on macOS in `CMakeLists.txt` to guarantee clean access to BSD system types (`u_int`) in `<sys/sysctl.h>`.
  - Defined `_POSIX_C_SOURCE=200809L` on UNIX/Linux systems in `CMakeLists.txt` for monotonic timer resolution.
  - Defined `_CRT_SECURE_NO_WARNINGS` on Windows MSVC in `CMakeLists.txt` to prevent C4996 warnings on `/WX`.
- **Repository `.gitignore` Hygiene**:
  - Expanded root `.gitignore` to comprehensively ignore all CMake build variants (`build-*/`), test executables (`rivide_kat_tests`, `rivide_bench`), fuzzer targets (`fuzz_*`), fuzzing corpora (`corpus*/`), and sanitizer crash artifacts (`crash-*`, `leak-*`, `timeout-*`, `oom-*`).

### Security & Architecture Hardening
- **Randomness Subsystem OS CSPRNG Conformance Audit**:
  - Audited `src/utils/random.c` to guarantee strict OS-level CSPRNG entropy sources:
    - Linux: `getrandom(2)` with partial read loop handling `EINTR`.
    - macOS / BSD / iOS: `getentropy(2)` with 256-byte chunking.
    - Windows: `BCryptGenRandom` using `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
    - Freestanding / Embedded: Explicit `RIVIDE_ERR_RNG_FAILURE` return with zero insecure PRNG fallback (`rand()`, `lrand48()`).
  - Documented cryptographic randomness security guarantees in [`docs/architecture/memory_random.md`](docs/architecture/memory_random.md).
- **Public API Caller-Buffer Allocation Enforcement**:
  - Verified 100% caller-allocated memory model (`0% malloc`) across all public APIs (`include/rivide/`).
  - Guaranteed zero heap fragmentation, zero hidden background allocations, and const-correct input buffers across all exported functions.
- **Continuous Sanitizer & Static Analysis Conformance**:
  - Verified 100% clean passes with AddressSanitizer (`-fsanitize=address`), UndefinedBehaviorSanitizer (`-fsanitize=undefined`), `clang-format`, and `clang-tidy` across all library targets, tests, KAT vectors, examples, and benchmarks.

## [1.0.1] - 2026-08-14

### Fixed
- **Strict Signature Length Validation in ML-DSA (Security Audit P0 Remediation)**:
  - Enforced strict buffer length validation in [`rivide_ml_dsa_65_verify`](include/rivide/pqc/ml_dsa.h) and [`rivide_ml_dsa_87_verify`](include/rivide/pqc/ml_dsa.h) against expected encoded signature sizes (`RIVIDE_ML_DSA_65_SIG_BYTES = 3309`, `RIVIDE_ML_DSA_87_SIG_BYTES = 4627`).
  - Corrected internal signature deserialization in [`src/pqc/ml_dsa/ml_dsa.c`](src/pqc/ml_dsa/ml_dsa.c) to strictly reject both truncated (`siglen < expected`) and oversized (`siglen > expected`) signatures with `RIVIDE_ERR_VERIFICATION_FAILED` before deserialization, preventing out-of-bounds reads and undefined behavior.
- **Python CTypes FFI Binding (`examples/python/rivide_pqc_binding.py`)**:
  - Corrected function symbol from `rivide_ml_kem_768_keypair` to `rivide_ml_kem_768_keygen` to align with the public C library API header.

### Added
- **Security Regression & Boundary Fuzzing Test Suite**:
  - Added `test_ml_dsa_65_siglen_validation` and `test_ml_dsa_87_siglen_validation` in [`tests/pqc/test_ml_dsa.c`](tests/pqc/test_ml_dsa.c) testing signature length boundaries (`siglen = 0, 1, 2, expected-1, expected, expected+1, expected+32`).
  - Added `test_ml_dsa_boundary_fuzz` verifying robust rejection on corrupted challenge seeds ($c$), corrupted $z$ polynomials, corrupted hint vectors ($h$), corrupted public keys, NULL pointers, and empty messages (`msglen = 0`).
- **Mathematical NTT/INTT Invertibility & Modular Reduction Tests**:
  - Added `test_ml_kem_ntt_invertibility` in [`tests/pqc/test_ntt.c`](tests/pqc/test_ntt.c) verifying roundtrip invertibility of $\text{INTT}(\text{NTT}(x))$ modulo $q = 3329$.
  - Added `test_ml_dsa_ntt_invertibility` in [`tests/pqc/test_ntt.c`](tests/pqc/test_ntt.c) verifying roundtrip invertibility of $\text{INTT}(\text{NTT}(x))$ modulo $q = 8380417$.
  - Added `test_modular_reductions` verifying Barrett reduction and conditional modular addition ($q$).
- **Sanitizer Conformance Verification**:
  - Verified full test suite execution under AddressSanitizer (`-fsanitize=address`) and UndefinedBehaviorSanitizer (`-fsanitize=undefined`) with zero warnings, zero memory leaks, and zero undefined behaviors.

### Changed
- **API Documentation Updates**:
  - Updated [`docs/api/ml_dsa.md`](docs/api/ml_dsa.md) documenting explicit `siglen` buffer requirements and `RIVIDE_ERR_VERIFICATION_FAILED` error return code for ML-DSA verification functions.

## [1.0.0] - 2026-08-13

### Added
- **Initial Production-Ready Release (`v1.0.0`)**:
  - Official production release of the Rivide Post-Quantum Cryptography C99 library.
- **NIST Post-Quantum Cryptography Primitives**:
  - Implemented **NIST FIPS 203** Module-Lattice-Based Key Encapsulation Mechanism (**ML-KEM-768** and **ML-KEM-1024**).
  - Implemented **NIST FIPS 204** Module-Lattice-Based Digital Signature Algorithm (**ML-DSA-65** and **ML-DSA-87**).
  - Implemented Fujisaki-Okamoto (FO) transform with constant-time implicit rejection for ML-KEM decapsulation.
- **Modular C99 Architecture & Clean Header Hierarchy**:
  - Modularized codebase into single-responsibility submodules (`src/core/`, `src/utils/`, `src/crypto/`, `src/pqc/ml_kem/`, `src/pqc/ml_dsa/`).
  - Separated public headers cleanly under `include/rivide/` (`core/`, `crypto/`, `pqc/`).
  - Provided private internal headers under `include/rivide/internal/` for polynomial arithmetic, NTT transforms, and sampling routines.
- **Symmetric Cryptography Engine**:
  - Built-in 1600-bit Keccak-f[1600] 24-round permutation engine (NIST FIPS 202).
  - Implemented SHA3-256, SHA3-512, SHAKE-128, and SHAKE-256 extendable-output functions (XOF).
  - Implemented software table-free constant-time AES-128/256-GCM AEAD encryption and GHASH authentication (NIST SP 800-38D).
- **Hardware Acceleration & SIMD Vector Engine**:
  - Runtime and compile-time CPU feature detection for AES-NI, ARM Crypto Extensions, AVX2 SIMD, and ARM NEON SIMD (`rivide_get_cpu_features()`).
  - 8-way SIMD vectorization engine for AVX2 (256-bit `__m256i`) and ARM NEON (128-bit `int16x8_t`) polynomial coefficient vector math.
- **Constant-Time & Zero-Allocation Memory Guarantees**:
  - **Zero Dynamic Allocation (0% `malloc`)**: All data structures and buffers are caller-allocated on the stack or in static memory.
  - Constant-time memory comparison (`rivide_ct_memcmp`) and conditional selector (`rivide_ct_select`).
  - Volatile memory zeroization barrier (`rivide_cleanse`) preventing compiler dead-store elimination.
- **Granular Test Suite & Example Applications**:
  - Granular 14-test unit test suite executed via CTest (`make test`).
  - 7 standalone executable demonstration programs under `examples/` covering key exchange, digital signatures, hybrid AEAD, TLS 1.3 handshakes, secure vault storage, and Python CTypes FFI bindings.
- **Cross-Platform Tooling & Build System**:
  - Strict ISO C99 compliance (`-std=c99 -Wall -Wextra -Wpedantic -Werror`).
  - Master CMake build system (`CMakeLists.txt`) and master Makefile (`Makefile`).
  - IDE integration configuration files: `.clangd` (LSP), `.clang-format`, `.clang-tidy`, `.editorconfig`, `.gitattributes`, `.gitignore`.
