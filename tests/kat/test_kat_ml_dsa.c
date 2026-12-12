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
 * @file test_kat_ml_dsa.c
 * @brief Official NIST ACVP FIPS 204 Known Answer Tests for ML-DSA-65 and ML-DSA-87.
 */

#include "test_kat_harness.h"
#include "vectors/acvp_ml_dsa_vectors.h"

static int run_dsa_65_keygen_case(const uint8_t seed[32], const uint8_t pk_digest[32],
                                  const uint8_t sk_digest[32]) {
    uint8_t pk[RIVIDE_ML_DSA_65_PK_BYTES];
    uint8_t sk[RIVIDE_ML_DSA_65_SK_BYTES];
    uint8_t digest[32];

    kat_rng_seed(seed, 32);
    KAT_ASSERT(rivide_ml_dsa_65_keygen(pk, sk) == RIVIDE_SUCCESS);
    kat_rng_reset();

    rivide_sha3_256(digest, pk, sizeof(pk));
    KAT_ASSERT_BYTES_EQ(digest, pk_digest, 32);

    rivide_sha3_256(digest, sk, sizeof(sk));
    KAT_ASSERT_BYTES_EQ(digest, sk_digest, 32);

    rivide_cleanse(sk, sizeof(sk));
    return 0;
}

static int run_dsa_87_keygen_case(const uint8_t seed[32], const uint8_t pk_digest[32],
                                  const uint8_t sk_digest[32]) {
    uint8_t pk[RIVIDE_ML_DSA_87_PK_BYTES];
    uint8_t sk[RIVIDE_ML_DSA_87_SK_BYTES];
    uint8_t digest[32];

    kat_rng_seed(seed, 32);
    KAT_ASSERT(rivide_ml_dsa_87_keygen(pk, sk) == RIVIDE_SUCCESS);
    kat_rng_reset();

    rivide_sha3_256(digest, pk, sizeof(pk));
    KAT_ASSERT_BYTES_EQ(digest, pk_digest, 32);

    rivide_sha3_256(digest, sk, sizeof(sk));
    KAT_ASSERT_BYTES_EQ(digest, sk_digest, 32);

    rivide_cleanse(sk, sizeof(sk));
    return 0;
}

int kat_ml_dsa_65_acvp_vectors(void) {
    uint8_t sig[RIVIDE_ML_DSA_65_SIG_BYTES];
    size_t siglen = sizeof(sig);
    uint8_t digest[32];
    rivide_status_t ver_status;

    if (run_dsa_65_keygen_case(acvp_dsa_65_kg_0_seed, acvp_dsa_65_kg_0_pk_sha3,
                               acvp_dsa_65_kg_0_sk_sha3) != 0) {
        return 1;
    }
    if (run_dsa_65_keygen_case(acvp_dsa_65_kg_1_seed, acvp_dsa_65_kg_1_pk_sha3,
                               acvp_dsa_65_kg_1_sk_sha3) != 0) {
        return 1;
    }

    /* Deterministic pure external SigGen ACVP vector (empty context). */
    KAT_ASSERT(rivide_ml_dsa_65_sign(sig, &siglen, acvp_dsa_65_sg_msg, sizeof(acvp_dsa_65_sg_msg),
                                     acvp_dsa_65_sg_sk) == RIVIDE_SUCCESS);
    KAT_ASSERT(siglen == RIVIDE_ML_DSA_65_SIG_BYTES);
    rivide_sha3_256(digest, sig, siglen);
    KAT_ASSERT_BYTES_EQ(digest, acvp_dsa_65_sg_sig_sha3, 32);

    /* External pure SigVer ACVP vector (negative rejection check). */
    ver_status =
        rivide_ml_dsa_65_verify(acvp_dsa_65_sv_sig, sizeof(acvp_dsa_65_sv_sig), acvp_dsa_65_sv_msg,
                                sizeof(acvp_dsa_65_sv_msg), acvp_dsa_65_sv_pk);
    KAT_ASSERT((ver_status == RIVIDE_SUCCESS) == (acvp_dsa_65_sv_expected_pass != 0));

    return 0;
}

int kat_ml_dsa_87_acvp_vectors(void) {
    uint8_t sig[RIVIDE_ML_DSA_87_SIG_BYTES];
    size_t siglen = sizeof(sig);
    uint8_t digest[32];
    rivide_status_t ver_status;

    if (run_dsa_87_keygen_case(acvp_dsa_87_kg_0_seed, acvp_dsa_87_kg_0_pk_sha3,
                               acvp_dsa_87_kg_0_sk_sha3) != 0) {
        return 1;
    }
    if (run_dsa_87_keygen_case(acvp_dsa_87_kg_1_seed, acvp_dsa_87_kg_1_pk_sha3,
                               acvp_dsa_87_kg_1_sk_sha3) != 0) {
        return 1;
    }

    /* Deterministic pure external SigGen ACVP vector (empty context). */
    KAT_ASSERT(rivide_ml_dsa_87_sign(sig, &siglen, acvp_dsa_87_sg_msg, sizeof(acvp_dsa_87_sg_msg),
                                     acvp_dsa_87_sg_sk) == RIVIDE_SUCCESS);
    KAT_ASSERT(siglen == RIVIDE_ML_DSA_87_SIG_BYTES);
    rivide_sha3_256(digest, sig, siglen);
    KAT_ASSERT_BYTES_EQ(digest, acvp_dsa_87_sg_sig_sha3, 32);

    /* External pure SigVer ACVP vector (negative rejection check). */
    ver_status =
        rivide_ml_dsa_87_verify(acvp_dsa_87_sv_sig, sizeof(acvp_dsa_87_sv_sig), acvp_dsa_87_sv_msg,
                                sizeof(acvp_dsa_87_sv_msg), acvp_dsa_87_sv_pk);
    KAT_ASSERT((ver_status == RIVIDE_SUCCESS) == (acvp_dsa_87_sv_expected_pass != 0));

    return 0;
}
