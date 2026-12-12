<!--
SPDX-License-Identifier: MIT

Rivide Post-Quantum Cryptography Library
Copyright (C) 2026 Moh. Ananda Firmansyah Putra
-->

# Testing: LLVM libFuzzer Continuous Fuzzing & Coverage

Documentation for coverage-guided continuous security fuzzing, sanitizer integration, and code coverage instrumentation in **Rivide**.

## 1. Prerequisites & Compilation

Fuzzing targets require the Clang compiler with AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan):

```bash
make fuzz CC=clang
```

Compiled with flags:
- `-fsanitize=fuzzer,address,undefined`
- `-fno-omit-frame-pointer -g -O1`
- `-fprofile-instr-generate -fcoverage-mapping` (for coverage reporting)

## 2. Fuzzing Target Binaries

| Target Binary | Subsystem Under Fuzzing | Target Function & Invariant Under Test |
| :--- | :--- | :--- |
| `fuzz_ml_kem_decaps` | ML-KEM-768 / 1024 | Arbitrary malformed ciphertext/secret key decapsulation, key checks, and implicit rejection |
| `fuzz_ml_dsa_verify` | ML-DSA-65 / 87 | Arbitrary signature parsing, hint vector unpacking, and verification |
| `fuzz_ml_dsa_sign` | ML-DSA-65 / 87 | Arbitrary secret key vector bounds validation and deterministic signing |
| `fuzz_aes_gcm` | AES-GCM AEAD | Malformed tag, IV, and payload parsing against authentication failures |
| `fuzz_sha3` | SHA-3 / SHAKE | Arbitrary length input stream absorption and permutation transitions |
| `fuzz_ntt` | NTT & Polynomial Arithmetic | Forward/inverse NTT invertibility, basemul, and modular reductions |

## 3. Running Continuous Fuzzing & Corpus Management

```bash
# Run ML-KEM decapsulation fuzzer using the repository seed corpus
./build-fuzz/fuzz_ml_kem_decaps -runs=1000000 -max_len=4096 fuzz/corpus/fuzz_ml_kem_decaps/

# Run ML-DSA signature verification fuzzer
./build-fuzz/fuzz_ml_dsa_verify -runs=1000000 -max_len=8192 fuzz/corpus/fuzz_ml_dsa_verify/

# Run ML-DSA secret-key validation and signing fuzzer
./build-fuzz/fuzz_ml_dsa_sign -runs=1000000 -max_len=8192 fuzz/corpus/fuzz_ml_dsa_sign/

# Run NTT and polynomial arithmetic fuzzer
./build-fuzz/fuzz_ntt -runs=1000000 -max_len=2048 fuzz/corpus/fuzz_ntt/
```

## 4. Measuring Code Coverage with LLVM Coverage Tools

Generate detailed line-by-line coverage reports using `llvm-profdata` and `llvm-cov`:

```bash
# 1. Execute fuzzer over seed corpus to generate default.profraw
LLVM_PROFILE_FILE="fuzz_kem.profraw" ./build-fuzz/fuzz_ml_kem_decaps -runs=50000 fuzz/corpus/fuzz_ml_kem_decaps/

# 2. Merge raw profile data
llvm-profdata merge -sparse fuzz_kem.profraw -o fuzz_kem.profdata

# 3. Generate HTML coverage report
llvm-cov show ./build-fuzz/fuzz_ml_kem_decaps \
    -instr-profile=fuzz_kem.profdata \
    -format=html -output-dir=coverage_report/
```

## 5. Continuous Fuzzing & Security Automation (CI/CD)

Rivide integrates automated continuous fuzzing into GitHub Actions (`.github/workflows/ci.yml`) under the `security-fuzzing` job:

- **Target Engines**: `fuzz_ml_kem_decaps`, `fuzz_ml_dsa_verify`, `fuzz_ml_dsa_sign`, `fuzz_aes_gcm`, `fuzz_sha3`, and `fuzz_ntt`.
- **Sanitizers**: AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan).
- **Execution Invariant**: Every pull request and commit to `main` executes continuous fuzzing with randomized malformed inputs to formally verify that no edge-case or corrupted payload can cause crashes, out-of-bounds reads/writes, integer overflows, or undefined behavior.

