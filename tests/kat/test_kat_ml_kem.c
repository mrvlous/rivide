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
 * @file test_kat_ml_kem.c
 * @brief Official NIST ACVP FIPS 203 Known Answer Tests for ML-KEM-768 and ML-KEM-1024.
 */

#include "test_kat_harness.h"
#include "vectors/acvp_ml_kem_vectors.h"

static int run_kem_768_keygen_case(const uint8_t d[32], const uint8_t z[32],
                                   const uint8_t ek_digest[32], const uint8_t dk_digest[32]) {
    uint8_t seed[64];
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t digest[32];

    memcpy(seed, d, 32);
    memcpy(seed + 32, z, 32);
    kat_rng_seed(seed, sizeof(seed));
    KAT_ASSERT(rivide_ml_kem_768_keygen(pk, sk) == RIVIDE_SUCCESS);
    kat_rng_reset();

    rivide_sha3_256(digest, pk, sizeof(pk));
    KAT_ASSERT_BYTES_EQ(digest, ek_digest, 32);

    rivide_sha3_256(digest, sk, sizeof(sk));
    KAT_ASSERT_BYTES_EQ(digest, dk_digest, 32);

    rivide_cleanse(seed, sizeof(seed));
    rivide_cleanse(sk, sizeof(sk));
    return 0;
}

static int run_kem_768_encaps_case(const uint8_t ek[RIVIDE_ML_KEM_768_PK_BYTES],
                                   const uint8_t m[32], const uint8_t ct_digest[32],
                                   const uint8_t expected_ss[32]) {
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t digest[32];

    kat_rng_seed(m, 32);
    KAT_ASSERT(rivide_ml_kem_768_encaps(ct, ss, ek) == RIVIDE_SUCCESS);
    kat_rng_reset();

    rivide_sha3_256(digest, ct, sizeof(ct));
    KAT_ASSERT_BYTES_EQ(digest, ct_digest, 32);
    KAT_ASSERT_BYTES_EQ(ss, expected_ss, 32);

    rivide_cleanse(ss, sizeof(ss));
    return 0;
}

static int run_kem_1024_keygen_case(const uint8_t d[32], const uint8_t z[32],
                                    const uint8_t ek_digest[32], const uint8_t dk_digest[32]) {
    uint8_t seed[64];
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t digest[32];

    memcpy(seed, d, 32);
    memcpy(seed + 32, z, 32);
    kat_rng_seed(seed, sizeof(seed));
    KAT_ASSERT(rivide_ml_kem_1024_keygen(pk, sk) == RIVIDE_SUCCESS);
    kat_rng_reset();

    rivide_sha3_256(digest, pk, sizeof(pk));
    KAT_ASSERT_BYTES_EQ(digest, ek_digest, 32);

    rivide_sha3_256(digest, sk, sizeof(sk));
    KAT_ASSERT_BYTES_EQ(digest, dk_digest, 32);

    rivide_cleanse(seed, sizeof(seed));
    rivide_cleanse(sk, sizeof(sk));
    return 0;
}

static int run_kem_1024_encaps_case(const uint8_t ek[RIVIDE_ML_KEM_1024_PK_BYTES],
                                    const uint8_t m[32], const uint8_t ct_digest[32],
                                    const uint8_t expected_ss[32]) {
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t digest[32];

    kat_rng_seed(m, 32);
    KAT_ASSERT(rivide_ml_kem_1024_encaps(ct, ss, ek) == RIVIDE_SUCCESS);
    kat_rng_reset();

    rivide_sha3_256(digest, ct, sizeof(ct));
    KAT_ASSERT_BYTES_EQ(digest, ct_digest, 32);
    KAT_ASSERT_BYTES_EQ(ss, expected_ss, 32);

    rivide_cleanse(ss, sizeof(ss));
    return 0;
}

int kat_ml_kem_768_acvp_vectors(void) {
    uint8_t ct_out[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];

    if (run_kem_768_keygen_case(acvp_kem_768_kg_0_d, acvp_kem_768_kg_0_z, acvp_kem_768_kg_0_ek_sha3,
                                acvp_kem_768_kg_0_dk_sha3) != 0) {
        return 1;
    }
    if (run_kem_768_keygen_case(acvp_kem_768_kg_1_d, acvp_kem_768_kg_1_z, acvp_kem_768_kg_1_ek_sha3,
                                acvp_kem_768_kg_1_dk_sha3) != 0) {
        return 1;
    }

    if (run_kem_768_encaps_case(acvp_kem_768_enc_0_ek, acvp_kem_768_enc_0_m,
                                acvp_kem_768_enc_0_ct_sha3, acvp_kem_768_enc_0_ss) != 0) {
        return 1;
    }
    if (run_kem_768_encaps_case(acvp_kem_768_enc_1_ek, acvp_kem_768_enc_1_m,
                                acvp_kem_768_enc_1_ct_sha3, acvp_kem_768_enc_1_ss) != 0) {
        return 1;
    }

    KAT_ASSERT(rivide_ml_kem_768_decaps(ss, acvp_kem_768_dec_0_ct, acvp_kem_768_dec_0_dk) ==
               RIVIDE_SUCCESS);
    KAT_ASSERT_BYTES_EQ(ss, acvp_kem_768_dec_0_ss, 32);

    KAT_ASSERT(rivide_ml_kem_768_decaps(ss, acvp_kem_768_dec_1_ct, acvp_kem_768_dec_1_dk) ==
               RIVIDE_SUCCESS);
    KAT_ASSERT_BYTES_EQ(ss, acvp_kem_768_dec_1_ss, 32);

    /* Negative ACVP keyCheck vectors. */
    KAT_ASSERT(rivide_ml_kem_768_encaps(ct_out, ss, acvp_kem_768_bad_ek) ==
               RIVIDE_ERR_INVALID_PARAM);
    KAT_ASSERT(rivide_ml_kem_768_decaps(ss, acvp_kem_768_dec_0_ct, acvp_kem_768_bad_dk) ==
               RIVIDE_ERR_INVALID_PARAM);

    rivide_cleanse(ss, sizeof(ss));
    return 0;
}

int kat_ml_kem_1024_acvp_vectors(void) {
    uint8_t ct_out[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];

    if (run_kem_1024_keygen_case(acvp_kem_1024_kg_0_d, acvp_kem_1024_kg_0_z,
                                 acvp_kem_1024_kg_0_ek_sha3, acvp_kem_1024_kg_0_dk_sha3) != 0) {
        return 1;
    }
    if (run_kem_1024_keygen_case(acvp_kem_1024_kg_1_d, acvp_kem_1024_kg_1_z,
                                 acvp_kem_1024_kg_1_ek_sha3, acvp_kem_1024_kg_1_dk_sha3) != 0) {
        return 1;
    }

    if (run_kem_1024_encaps_case(acvp_kem_1024_enc_0_ek, acvp_kem_1024_enc_0_m,
                                 acvp_kem_1024_enc_0_ct_sha3, acvp_kem_1024_enc_0_ss) != 0) {
        return 1;
    }
    if (run_kem_1024_encaps_case(acvp_kem_1024_enc_1_ek, acvp_kem_1024_enc_1_m,
                                 acvp_kem_1024_enc_1_ct_sha3, acvp_kem_1024_enc_1_ss) != 0) {
        return 1;
    }

    KAT_ASSERT(rivide_ml_kem_1024_decaps(ss, acvp_kem_1024_dec_0_ct, acvp_kem_1024_dec_0_dk) ==
               RIVIDE_SUCCESS);
    KAT_ASSERT_BYTES_EQ(ss, acvp_kem_1024_dec_0_ss, 32);

    KAT_ASSERT(rivide_ml_kem_1024_decaps(ss, acvp_kem_1024_dec_1_ct, acvp_kem_1024_dec_1_dk) ==
               RIVIDE_SUCCESS);
    KAT_ASSERT_BYTES_EQ(ss, acvp_kem_1024_dec_1_ss, 32);

    /* Negative ACVP keyCheck vectors. */
    KAT_ASSERT(rivide_ml_kem_1024_encaps(ct_out, ss, acvp_kem_1024_bad_ek) ==
               RIVIDE_ERR_INVALID_PARAM);
    KAT_ASSERT(rivide_ml_kem_1024_decaps(ss, acvp_kem_1024_dec_0_ct, acvp_kem_1024_bad_dk) ==
               RIVIDE_ERR_INVALID_PARAM);

    rivide_cleanse(ss, sizeof(ss));
    return 0;
}
