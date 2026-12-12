/*
 * SPDX-License-Identifier: MIT
 *
 * Rivide Post-Quantum Cryptography Library
 * Copyright (C) 2026 Moh. Ananda Firmansyah Putra
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 */

/**
 * @file fuzz_ml_dsa_sign.c
 * @brief LLVM libFuzzer target for ML-DSA-65 and ML-DSA-87 secret key validation and signing.
 */

#include <stddef.h>
#include <stdint.h>

#include "rivide/rivide.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int initialized = 0;
    if (!initialized) {
        rivide_init();
        initialized = 1;
    }

    uint8_t sig[RIVIDE_ML_DSA_87_SIG_BYTES];

    /* Fuzz ML-DSA-65 Signing with arbitrary secret key and message */
    if (size >= RIVIDE_ML_DSA_65_SK_BYTES) {
        const uint8_t *sk = data;
        const uint8_t *msg = data + RIVIDE_ML_DSA_65_SK_BYTES;
        size_t msglen = size - RIVIDE_ML_DSA_65_SK_BYTES;
        size_t siglen = RIVIDE_ML_DSA_65_SIG_BYTES;

        rivide_ml_dsa_65_sign(sig, &siglen, msg, msglen, sk);
        rivide_cleanse(sig, RIVIDE_ML_DSA_65_SIG_BYTES);
    }

    /* Fuzz ML-DSA-87 Signing with arbitrary secret key and message */
    if (size >= RIVIDE_ML_DSA_87_SK_BYTES) {
        const uint8_t *sk = data;
        const uint8_t *msg = data + RIVIDE_ML_DSA_87_SK_BYTES;
        size_t msglen = size - RIVIDE_ML_DSA_87_SK_BYTES;
        size_t siglen = RIVIDE_ML_DSA_87_SIG_BYTES;

        rivide_ml_dsa_87_sign(sig, &siglen, msg, msglen, sk);
        rivide_cleanse(sig, RIVIDE_ML_DSA_87_SIG_BYTES);
    }

    return 0;
}
