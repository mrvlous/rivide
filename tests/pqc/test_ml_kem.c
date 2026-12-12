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
 * @file test_ml_kem.c
 * @brief Unit tests for NIST FIPS 203 ML-KEM-768 and ML-KEM-1024.
 */

#include "rivide/crypto/sha3.h"
#include "rivide/pqc/ml_kem.h"

#include "test_harness.h"

int test_ml_kem_768_roundtrip(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_768_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_768_encaps(ct, ss_encap, pk));
    ASSERT_OK(rivide_ml_kem_768_decaps(ss_decap, ct, sk));

    ASSERT_MEM_EQ(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);

    return 0;
}

int test_ml_kem_768_invalid_ct(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_768_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_768_encaps(ct, ss_encap, pk));

    /* Tamper with ciphertext. */
    ct[0] ^= 0xFF;

    ASSERT_OK(rivide_ml_kem_768_decaps(ss_decap, ct, sk));

    /* Implicit rejection: shared secret must NOT match and must be deterministic. */
    ASSERT_MEM_NE(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);
    {
        uint8_t ss_decap_again[RIVIDE_ML_KEM_SS_BYTES];
        ASSERT_OK(rivide_ml_kem_768_decaps(ss_decap_again, ct, sk));
        ASSERT_MEM_EQ(ss_decap, ss_decap_again, RIVIDE_ML_KEM_SS_BYTES);
    }

    return 0;
}

int test_ml_kem_1024_roundtrip(void) {
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_1024_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_1024_encaps(ct, ss_encap, pk));
    ASSERT_OK(rivide_ml_kem_1024_decaps(ss_decap, ct, sk));

    ASSERT_MEM_EQ(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);

    return 0;
}

int test_ml_kem_768_invalid_sk_type_check(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_768_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_768_encaps(ct, ss_encap, pk));

    /* Inject non-canonical coefficient >= 3329 (0x0FFF = 4095) into s portion of sk. */
    sk[0] = 0xFF;
    sk[1] = 0x0F;

    /* Decapsulation must reject corrupted sk with RIVIDE_ERR_INVALID_PARAM. */
    ASSERT_EQ(rivide_ml_kem_768_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);

    return 0;
}

int test_ml_kem_768_invalid_pk_type_check(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_768_keygen(pk, sk));

    /* Inject non-canonical coefficient >= 3329 (0x0FFF = 4095) into t portion of pk. */
    pk[0] = 0xFF;
    pk[1] = 0x0F;

    /* Encapsulation must reject corrupted pk with RIVIDE_ERR_INVALID_PARAM. */
    ASSERT_EQ(rivide_ml_kem_768_encaps(ct, ss, pk), RIVIDE_ERR_INVALID_PARAM);

    return 0;
}

int test_ml_kem_1024_invalid_ct(void) {
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_1024_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_1024_encaps(ct, ss_encap, pk));

    /* Tamper with ciphertext. */
    ct[0] ^= 0xFF;

    ASSERT_OK(rivide_ml_kem_1024_decaps(ss_decap, ct, sk));

    /* Implicit rejection: shared secret must NOT match and must be deterministic. */
    ASSERT_MEM_NE(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);
    {
        uint8_t ss_decap_again[RIVIDE_ML_KEM_SS_BYTES];
        ASSERT_OK(rivide_ml_kem_1024_decaps(ss_decap_again, ct, sk));
        ASSERT_MEM_EQ(ss_decap, ss_decap_again, RIVIDE_ML_KEM_SS_BYTES);
    }

    return 0;
}

int test_ml_kem_1024_invalid_sk_type_check(void) {
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_1024_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_1024_encaps(ct, ss_encap, pk));

    /* Inject non-canonical coefficient >= 3329 (0x0FFF = 4095) into s portion of sk. */
    sk[0] = 0xFF;
    sk[1] = 0x0F;

    /* Decapsulation must reject corrupted sk with RIVIDE_ERR_INVALID_PARAM. */
    ASSERT_EQ(rivide_ml_kem_1024_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);

    return 0;
}

int test_ml_kem_1024_invalid_pk_type_check(void) {
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_OK(rivide_ml_kem_1024_keygen(pk, sk));

    /* Inject non-canonical coefficient >= 3329 (0x0FFF = 4095) into t portion of pk. */
    pk[0] = 0xFF;
    pk[1] = 0x0F;

    /* Encapsulation must reject corrupted pk with RIVIDE_ERR_INVALID_PARAM. */
    ASSERT_EQ(rivide_ml_kem_1024_encaps(ct, ss, pk), RIVIDE_ERR_INVALID_PARAM);

    return 0;
}

int test_ml_kem_null_pointers(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss[RIVIDE_ML_KEM_SS_BYTES];

    ASSERT_EQ(rivide_ml_kem_768_keygen(NULL, sk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_768_keygen(pk, NULL), RIVIDE_ERR_NULL_PTR);

    ASSERT_EQ(rivide_ml_kem_768_encaps(NULL, ss, pk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_768_encaps(ct, NULL, pk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_768_encaps(ct, ss, NULL), RIVIDE_ERR_NULL_PTR);

    ASSERT_EQ(rivide_ml_kem_768_decaps(NULL, ct, sk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_768_decaps(ss, NULL, sk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_768_decaps(ss, ct, NULL), RIVIDE_ERR_NULL_PTR);

    ASSERT_EQ(rivide_ml_kem_1024_keygen(NULL, sk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_1024_keygen(pk, NULL), RIVIDE_ERR_NULL_PTR);

    ASSERT_EQ(rivide_ml_kem_1024_encaps(NULL, ss, pk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_1024_encaps(ct, NULL, pk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_1024_encaps(ct, ss, NULL), RIVIDE_ERR_NULL_PTR);

    ASSERT_EQ(rivide_ml_kem_1024_decaps(NULL, ct, sk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_1024_decaps(ss, NULL, sk), RIVIDE_ERR_NULL_PTR);
    ASSERT_EQ(rivide_ml_kem_1024_decaps(ss, ct, NULL), RIVIDE_ERR_NULL_PTR);

    return 0;
}

int test_ml_kem_768_invalid_sk_hash_check(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];
    size_t pk_offset = 384U * RIVIDE_ML_KEM_768_K;
    size_t h_pk_offset = pk_offset + RIVIDE_ML_KEM_768_PK_BYTES;

    ASSERT_OK(rivide_ml_kem_768_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_768_encaps(ct, ss_encap, pk));

    /* Control: valid keypair succeeds and matches shared secret. */
    ASSERT_OK(rivide_ml_kem_768_decaps(ss_decap, ct, sk));
    ASSERT_MEM_EQ(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);

    /* Tamper with cached H(pk) digest in sk. */
    sk[h_pk_offset] ^= 0x01;
    ASSERT_EQ(rivide_ml_kem_768_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);
    sk[h_pk_offset] ^= 0x01;

    /* Tamper with embedded pk in sk while leaving H(pk) unchanged. */
    sk[pk_offset] ^= 0x01;
    ASSERT_EQ(rivide_ml_kem_768_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);
    sk[pk_offset] ^= 0x01;

    /* Implicit rejection still works on valid sk with tampered ciphertext. */
    ct[0] ^= 0x01;
    ASSERT_OK(rivide_ml_kem_768_decaps(ss_decap, ct, sk));
    ASSERT_MEM_NE(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);

    return 0;
}

int test_ml_kem_1024_invalid_sk_hash_check(void) {
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];
    size_t pk_offset = 384U * RIVIDE_ML_KEM_1024_K;
    size_t h_pk_offset = pk_offset + RIVIDE_ML_KEM_1024_PK_BYTES;

    ASSERT_OK(rivide_ml_kem_1024_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_1024_encaps(ct, ss_encap, pk));

    /* Control: valid keypair succeeds and matches shared secret. */
    ASSERT_OK(rivide_ml_kem_1024_decaps(ss_decap, ct, sk));
    ASSERT_MEM_EQ(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);

    /* Tamper with cached H(pk) digest in sk. */
    sk[h_pk_offset] ^= 0x01;
    ASSERT_EQ(rivide_ml_kem_1024_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);
    sk[h_pk_offset] ^= 0x01;

    /* Tamper with embedded pk in sk while leaving H(pk) unchanged. */
    sk[pk_offset] ^= 0x01;
    ASSERT_EQ(rivide_ml_kem_1024_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);
    sk[pk_offset] ^= 0x01;

    /* Implicit rejection still works on valid sk with tampered ciphertext. */
    ct[0] ^= 0x01;
    ASSERT_OK(rivide_ml_kem_1024_decaps(ss_decap, ct, sk));
    ASSERT_MEM_NE(ss_encap, ss_decap, RIVIDE_ML_KEM_SS_BYTES);

    return 0;
}

int test_ml_kem_768_invalid_sk_embedded_pk_coeffs(void) {
    uint8_t pk[RIVIDE_ML_KEM_768_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_768_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_768_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];
    size_t pk_offset = 384U * RIVIDE_ML_KEM_768_K;
    size_t h_pk_offset = pk_offset + RIVIDE_ML_KEM_768_PK_BYTES;

    ASSERT_OK(rivide_ml_kem_768_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_768_encaps(ct, ss_encap, pk));

    /* Inject non-canonical coefficient >= 3329 into embedded pk and update H(pk) to match. */
    sk[pk_offset] = 0xFF;
    sk[pk_offset + 1] = 0x0F;
    rivide_sha3_256(sk + h_pk_offset, sk + pk_offset, RIVIDE_ML_KEM_768_PK_BYTES);

    ASSERT_EQ(rivide_ml_kem_768_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);

    return 0;
}

int test_ml_kem_1024_invalid_sk_embedded_pk_coeffs(void) {
    uint8_t pk[RIVIDE_ML_KEM_1024_PK_BYTES];
    uint8_t sk[RIVIDE_ML_KEM_1024_SK_BYTES];
    uint8_t ct[RIVIDE_ML_KEM_1024_CT_BYTES];
    uint8_t ss_encap[RIVIDE_ML_KEM_SS_BYTES];
    uint8_t ss_decap[RIVIDE_ML_KEM_SS_BYTES];
    size_t pk_offset = 384U * RIVIDE_ML_KEM_1024_K;
    size_t h_pk_offset = pk_offset + RIVIDE_ML_KEM_1024_PK_BYTES;

    ASSERT_OK(rivide_ml_kem_1024_keygen(pk, sk));
    ASSERT_OK(rivide_ml_kem_1024_encaps(ct, ss_encap, pk));

    /* Inject non-canonical coefficient >= 3329 into embedded pk and update H(pk) to match. */
    sk[pk_offset] = 0xFF;
    sk[pk_offset + 1] = 0x0F;
    rivide_sha3_256(sk + h_pk_offset, sk + pk_offset, RIVIDE_ML_KEM_1024_PK_BYTES);

    ASSERT_EQ(rivide_ml_kem_1024_decaps(ss_decap, ct, sk), RIVIDE_ERR_INVALID_PARAM);

    return 0;
}
