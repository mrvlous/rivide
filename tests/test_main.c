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
 * @file test_main.c
 * @brief Test suite entry point and test runner for Rivide.
 */

#include "test_harness.h"

int g_tests_run = 0;
int g_tests_passed = 0;
int g_tests_failed = 0;

/* External test declarations from sub-modules. */
extern int test_ml_kem_768_roundtrip(void);
extern int test_ml_kem_768_invalid_ct(void);
extern int test_ml_kem_768_invalid_sk_type_check(void);
extern int test_ml_kem_768_invalid_pk_type_check(void);
extern int test_ml_kem_768_invalid_sk_hash_check(void);
extern int test_ml_kem_1024_roundtrip(void);
extern int test_ml_kem_1024_invalid_ct(void);
extern int test_ml_kem_1024_invalid_sk_type_check(void);
extern int test_ml_kem_1024_invalid_pk_type_check(void);
extern int test_ml_kem_1024_invalid_sk_hash_check(void);
extern int test_ml_kem_768_invalid_sk_embedded_pk_coeffs(void);
extern int test_ml_kem_1024_invalid_sk_embedded_pk_coeffs(void);
extern int test_ml_kem_null_pointers(void);

extern int test_ml_dsa_65_roundtrip(void);
extern int test_ml_dsa_65_tampered_msg(void);
extern int test_ml_dsa_87_roundtrip(void);
extern int test_ml_dsa_65_siglen_validation(void);
extern int test_ml_dsa_87_siglen_validation(void);
extern int test_ml_dsa_boundary_fuzz(void);
extern int test_ml_dsa_null_and_buffer_bounds(void);
extern int test_ml_dsa_87_boundary_fuzz(void);
extern int test_ml_dsa_87_null_and_buffer_bounds(void);
extern int test_ml_dsa_65_invalid_sk_bounds(void);
extern int test_ml_dsa_87_invalid_sk_bounds(void);

extern int test_simd_poly_add_reduce(void);
extern int test_simd_poly_sub_reduce(void);
extern int test_simd_poly_pointwise_montgomery(void);
extern int test_ml_kem_ntt_invertibility(void);
extern int test_ml_dsa_ntt_invertibility(void);
extern int test_modular_reductions(void);
extern int test_pqc_internal_defensive_bounds(void);

extern int test_sha3_256_empty(void);
extern int test_sha3_512_empty(void);
extern int test_shake128_incremental(void);
extern int test_shake256_incremental(void);
extern int test_keccak_sponge_state_invariants(void);

extern int test_aes128_gcm_roundtrip(void);
extern int test_aes256_gcm_invalid_tag(void);
extern int test_aes_gcm_inplace(void);
extern int test_aes_gcm_partial_overlap_rejection(void);
extern int test_aes_gcm_boundary_lengths(void);
extern int test_aes_key_cleanse(void);
extern int test_aes_block_null_and_invalid_rounds(void);

extern int test_ct_memcmp(void);
extern int test_ct_select(void);
extern int test_random_bounds_and_callback(void);

int main(void) {
    rivide_status_t ret;

    printf("Rivide Test Suite v%s\n\n", rivide_version_string());

    ret = rivide_init();
    if (ret != RIVIDE_SUCCESS) {
        fprintf(stderr, "Failed to initialize Rivide: %s\n", rivide_status_str(ret));
        return 1;
    }

    printf("ML-KEM Tests:\n");
    RUN_TEST(test_ml_kem_768_roundtrip);
    RUN_TEST(test_ml_kem_768_invalid_ct);
    RUN_TEST(test_ml_kem_768_invalid_sk_type_check);
    RUN_TEST(test_ml_kem_768_invalid_pk_type_check);
    RUN_TEST(test_ml_kem_768_invalid_sk_hash_check);
    RUN_TEST(test_ml_kem_1024_roundtrip);
    RUN_TEST(test_ml_kem_1024_invalid_ct);
    RUN_TEST(test_ml_kem_1024_invalid_sk_type_check);
    RUN_TEST(test_ml_kem_1024_invalid_pk_type_check);
    RUN_TEST(test_ml_kem_1024_invalid_sk_hash_check);
    RUN_TEST(test_ml_kem_768_invalid_sk_embedded_pk_coeffs);
    RUN_TEST(test_ml_kem_1024_invalid_sk_embedded_pk_coeffs);
    RUN_TEST(test_ml_kem_null_pointers);

    printf("\nML-DSA Tests:\n");
    RUN_TEST(test_ml_dsa_65_roundtrip);
    RUN_TEST(test_ml_dsa_65_tampered_msg);
    RUN_TEST(test_ml_dsa_87_roundtrip);
    RUN_TEST(test_ml_dsa_65_siglen_validation);
    RUN_TEST(test_ml_dsa_87_siglen_validation);
    RUN_TEST(test_ml_dsa_boundary_fuzz);
    RUN_TEST(test_ml_dsa_null_and_buffer_bounds);
    RUN_TEST(test_ml_dsa_87_boundary_fuzz);
    RUN_TEST(test_ml_dsa_87_null_and_buffer_bounds);
    RUN_TEST(test_ml_dsa_65_invalid_sk_bounds);
    RUN_TEST(test_ml_dsa_87_invalid_sk_bounds);

    printf("\nSIMD & NTT Arithmetic Tests:\n");
    RUN_TEST(test_simd_poly_add_reduce);
    RUN_TEST(test_simd_poly_sub_reduce);
    RUN_TEST(test_simd_poly_pointwise_montgomery);
    RUN_TEST(test_ml_kem_ntt_invertibility);
    RUN_TEST(test_ml_dsa_ntt_invertibility);
    RUN_TEST(test_modular_reductions);
    RUN_TEST(test_pqc_internal_defensive_bounds);

    printf("\nCrypto Primitives Tests:\n");
    RUN_TEST(test_sha3_256_empty);
    RUN_TEST(test_sha3_512_empty);
    RUN_TEST(test_shake128_incremental);
    RUN_TEST(test_shake256_incremental);
    RUN_TEST(test_keccak_sponge_state_invariants);
    RUN_TEST(test_aes128_gcm_roundtrip);
    RUN_TEST(test_aes256_gcm_invalid_tag);
    RUN_TEST(test_aes_gcm_inplace);
    RUN_TEST(test_aes_gcm_partial_overlap_rejection);
    RUN_TEST(test_aes_gcm_boundary_lengths);
    RUN_TEST(test_aes_key_cleanse);
    RUN_TEST(test_aes_block_null_and_invalid_rounds);

    printf("\nUtility Tests:\n");
    RUN_TEST(test_ct_memcmp);
    RUN_TEST(test_ct_select);
    RUN_TEST(test_random_bounds_and_callback);

    printf("\nResults: %d/%d passed, %d failed\n", g_tests_passed, g_tests_run, g_tests_failed);

    return (g_tests_failed > 0) ? 1 : 0;
}
