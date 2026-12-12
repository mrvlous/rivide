// SPDX-License-Identifier: MIT
//
// Rivide Post-Quantum Cryptography Library
// Copyright (C) 2026 Moh. Ananda Firmansyah Putra
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.

//! Module-Lattice-Based Key Encapsulation Mechanism (ML-KEM, NIST FIPS 203).

use crate::error::RivideError;
use crate::sys::*;
use crate::utils::cleanse;

/// ML-KEM-768 Public Key (1184 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MlKem768PublicKey([u8; RIVIDE_ML_KEM_768_PK_BYTES]);

impl MlKem768PublicKey {
    /// Creates a new public key from a fixed-size byte array.
    pub const fn from_bytes(bytes: [u8; RIVIDE_ML_KEM_768_PK_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns a slice reference to the underlying bytes.
    pub fn as_bytes(&self) -> &[u8; RIVIDE_ML_KEM_768_PK_BYTES] {
        &self.0
    }
}

impl AsRef<[u8]> for MlKem768PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for MlKem768PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKem768PublicKey({} bytes)", self.0.len())
    }
}

/// ML-KEM-768 Secret Key (2400 bytes).
///
/// Automatically cleansed from memory using `rivide_cleanse` on drop.
/// Implements constant-time equality comparison and omits `Clone` to avoid
/// accidental duplication of secret material.
pub struct MlKem768SecretKey([u8; RIVIDE_ML_KEM_768_SK_BYTES]);

impl MlKem768SecretKey {
    /// Creates a new secret key from a fixed-size byte array.
    pub const fn from_bytes(bytes: [u8; RIVIDE_ML_KEM_768_SK_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns a slice reference to the underlying bytes.
    pub fn as_bytes(&self) -> &[u8; RIVIDE_ML_KEM_768_SK_BYTES] {
        &self.0
    }

    /// Explicitly duplicates the secret key bytes into a new zeroizing wrapper.
    pub fn try_clone(&self) -> Self {
        Self(self.0)
    }
}

impl PartialEq for MlKem768SecretKey {
    fn eq(&self, other: &Self) -> bool {
        crate::utils::ct_memcmp(&self.0, &other.0) == 0
    }
}

impl Eq for MlKem768SecretKey {}

impl AsRef<[u8]> for MlKem768SecretKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for MlKem768SecretKey {
    fn drop(&mut self) {
        cleanse(&mut self.0);
    }
}

impl std::fmt::Debug for MlKem768SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKem768SecretKey([REDACTED])")
    }
}

/// ML-KEM-768 Keypair containing public and secret keys.
#[derive(Debug, PartialEq, Eq)]
pub struct MlKem768KeyPair {
    pub public_key: MlKem768PublicKey,
    pub secret_key: MlKem768SecretKey,
}

/// ML-KEM-768 Encapsulation Result containing ciphertext and 32-byte shared secret.
pub struct MlKem768EncapsResult {
    pub ciphertext: [u8; RIVIDE_ML_KEM_768_CT_BYTES],
    pub shared_secret: [u8; RIVIDE_ML_KEM_768_SS_BYTES],
}

impl PartialEq for MlKem768EncapsResult {
    fn eq(&self, other: &Self) -> bool {
        self.ciphertext == other.ciphertext
            && crate::utils::ct_memcmp(&self.shared_secret, &other.shared_secret) == 0
    }
}

impl Eq for MlKem768EncapsResult {}

impl Drop for MlKem768EncapsResult {
    fn drop(&mut self) {
        cleanse(&mut self.shared_secret);
    }
}

impl std::fmt::Debug for MlKem768EncapsResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem768EncapsResult {{ ciphertext: [{} bytes], shared_secret: [REDACTED] }}",
            self.ciphertext.len()
        )
    }
}

/// ML-KEM 32-byte shared secret with automatic RAII zeroization on drop.
pub struct MlKemSharedSecret(pub [u8; 32]);

impl MlKemSharedSecret {
    /// Wraps a 32-byte shared secret in an RAII zeroizing container.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns a slice reference to the underlying 32-byte shared secret.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Explicitly duplicates the shared secret into a new zeroizing container.
    pub fn try_clone(&self) -> Self {
        Self(self.0)
    }
}

impl PartialEq for MlKemSharedSecret {
    fn eq(&self, other: &Self) -> bool {
        crate::utils::ct_memcmp(&self.0, &other.0) == 0
    }
}

impl Eq for MlKemSharedSecret {}

impl AsRef<[u8]> for MlKemSharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for MlKemSharedSecret {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for MlKemSharedSecret {
    fn drop(&mut self) {
        cleanse(&mut self.0);
    }
}

impl std::fmt::Debug for MlKemSharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKemSharedSecret([REDACTED])")
    }
}

/// ML-KEM-768 Key Encapsulation Mechanism (NIST Security Category 3).
pub struct MlKem768;

impl MlKem768 {
    /// Generates a new post-quantum ML-KEM-768 keypair.
    pub fn keypair() -> Result<MlKem768KeyPair, RivideError> {
        let mut pk = [0u8; RIVIDE_ML_KEM_768_PK_BYTES];
        let mut sk = MlKem768SecretKey([0u8; RIVIDE_ML_KEM_768_SK_BYTES]);

        let status = unsafe { rivide_ml_kem_768_keygen(pk.as_mut_ptr(), sk.0.as_mut_ptr()) };
        RivideError::from_status(status)?;
        Ok(MlKem768KeyPair {
            public_key: MlKem768PublicKey(pk),
            secret_key: sk,
        })
    }

    /// Encapsulates a 32-byte shared secret under a recipient's public key.
    pub fn encapsulate(
        public_key: &MlKem768PublicKey,
    ) -> Result<MlKem768EncapsResult, RivideError> {
        let mut ct = [0u8; RIVIDE_ML_KEM_768_CT_BYTES];
        let mut ss = [0u8; RIVIDE_ML_KEM_768_SS_BYTES];

        let status = unsafe {
            rivide_ml_kem_768_encaps(ct.as_mut_ptr(), ss.as_mut_ptr(), public_key.0.as_ptr())
        };
        if let Err(err) = RivideError::from_status(status) {
            cleanse(&mut ss);
            return Err(err);
        }
        Ok(MlKem768EncapsResult {
            ciphertext: ct,
            shared_secret: ss,
        })
    }

    /// Decapsulates a 32-byte shared secret from a ciphertext using a secret key.
    ///
    /// Returns a raw `[u8; 32]` array; prefer [`Self::decapsulate_secret`] for automatic RAII
    /// zeroization when the shared secret goes out of scope.
    pub fn decapsulate(
        ciphertext: &[u8; RIVIDE_ML_KEM_768_CT_BYTES],
        secret_key: &MlKem768SecretKey,
    ) -> Result<[u8; RIVIDE_ML_KEM_768_SS_BYTES], RivideError> {
        let mut ss = [0u8; RIVIDE_ML_KEM_768_SS_BYTES];

        let status = unsafe {
            rivide_ml_kem_768_decaps(ss.as_mut_ptr(), ciphertext.as_ptr(), secret_key.0.as_ptr())
        };
        if let Err(err) = RivideError::from_status(status) {
            cleanse(&mut ss);
            return Err(err);
        }
        Ok(ss)
    }

    /// Decapsulates a 32-byte shared secret into an RAII zeroizing `MlKemSharedSecret` container.
    pub fn decapsulate_secret(
        ciphertext: &[u8; RIVIDE_ML_KEM_768_CT_BYTES],
        secret_key: &MlKem768SecretKey,
    ) -> Result<MlKemSharedSecret, RivideError> {
        Self::decapsulate(ciphertext, secret_key).map(MlKemSharedSecret)
    }
}

/// ML-KEM-1024 Public Key (1568 bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MlKem1024PublicKey([u8; RIVIDE_ML_KEM_1024_PK_BYTES]);

impl MlKem1024PublicKey {
    pub const fn from_bytes(bytes: [u8; RIVIDE_ML_KEM_1024_PK_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; RIVIDE_ML_KEM_1024_PK_BYTES] {
        &self.0
    }
}

impl AsRef<[u8]> for MlKem1024PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for MlKem1024PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKem1024PublicKey({} bytes)", self.0.len())
    }
}

/// ML-KEM-1024 Secret Key (3168 bytes).
///
/// Automatically cleansed from memory using `rivide_cleanse` on drop.
/// Implements constant-time equality comparison and omits `Clone` to avoid
/// accidental duplication of secret material.
pub struct MlKem1024SecretKey([u8; RIVIDE_ML_KEM_1024_SK_BYTES]);

impl MlKem1024SecretKey {
    pub const fn from_bytes(bytes: [u8; RIVIDE_ML_KEM_1024_SK_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; RIVIDE_ML_KEM_1024_SK_BYTES] {
        &self.0
    }

    /// Explicitly duplicates the secret key bytes into a new zeroizing wrapper.
    pub fn try_clone(&self) -> Self {
        Self(self.0)
    }
}

impl PartialEq for MlKem1024SecretKey {
    fn eq(&self, other: &Self) -> bool {
        crate::utils::ct_memcmp(&self.0, &other.0) == 0
    }
}

impl Eq for MlKem1024SecretKey {}

impl AsRef<[u8]> for MlKem1024SecretKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for MlKem1024SecretKey {
    fn drop(&mut self) {
        cleanse(&mut self.0);
    }
}

impl std::fmt::Debug for MlKem1024SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlKem1024SecretKey([REDACTED])")
    }
}

/// ML-KEM-1024 Keypair containing public and secret keys.
#[derive(Debug, PartialEq, Eq)]
pub struct MlKem1024KeyPair {
    pub public_key: MlKem1024PublicKey,
    pub secret_key: MlKem1024SecretKey,
}

/// ML-KEM-1024 Encapsulation Result.
pub struct MlKem1024EncapsResult {
    pub ciphertext: [u8; RIVIDE_ML_KEM_1024_CT_BYTES],
    pub shared_secret: [u8; RIVIDE_ML_KEM_1024_SS_BYTES],
}

impl PartialEq for MlKem1024EncapsResult {
    fn eq(&self, other: &Self) -> bool {
        self.ciphertext == other.ciphertext
            && crate::utils::ct_memcmp(&self.shared_secret, &other.shared_secret) == 0
    }
}

impl Eq for MlKem1024EncapsResult {}

impl Drop for MlKem1024EncapsResult {
    fn drop(&mut self) {
        cleanse(&mut self.shared_secret);
    }
}

impl std::fmt::Debug for MlKem1024EncapsResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem1024EncapsResult {{ ciphertext: [{} bytes], shared_secret: [REDACTED] }}",
            self.ciphertext.len()
        )
    }
}

/// ML-KEM-1024 Key Encapsulation Mechanism (NIST Security Category 5).
pub struct MlKem1024;

impl MlKem1024 {
    /// Generates a new post-quantum ML-KEM-1024 keypair.
    pub fn keypair() -> Result<MlKem1024KeyPair, RivideError> {
        let mut pk = [0u8; RIVIDE_ML_KEM_1024_PK_BYTES];
        let mut sk = MlKem1024SecretKey([0u8; RIVIDE_ML_KEM_1024_SK_BYTES]);

        let status = unsafe { rivide_ml_kem_1024_keygen(pk.as_mut_ptr(), sk.0.as_mut_ptr()) };
        RivideError::from_status(status)?;
        Ok(MlKem1024KeyPair {
            public_key: MlKem1024PublicKey(pk),
            secret_key: sk,
        })
    }

    /// Encapsulates a 32-byte shared secret under an ML-KEM-1024 public key.
    pub fn encapsulate(
        public_key: &MlKem1024PublicKey,
    ) -> Result<MlKem1024EncapsResult, RivideError> {
        let mut ct = [0u8; RIVIDE_ML_KEM_1024_CT_BYTES];
        let mut ss = [0u8; RIVIDE_ML_KEM_1024_SS_BYTES];

        let status = unsafe {
            rivide_ml_kem_1024_encaps(ct.as_mut_ptr(), ss.as_mut_ptr(), public_key.0.as_ptr())
        };
        if let Err(err) = RivideError::from_status(status) {
            cleanse(&mut ss);
            return Err(err);
        }
        Ok(MlKem1024EncapsResult {
            ciphertext: ct,
            shared_secret: ss,
        })
    }

    /// Decapsulates a 32-byte shared secret from an ML-KEM-1024 ciphertext.
    ///
    /// Returns a raw `[u8; 32]` array; prefer [`Self::decapsulate_secret`] for automatic RAII
    /// zeroization when the shared secret goes out of scope.
    pub fn decapsulate(
        ciphertext: &[u8; RIVIDE_ML_KEM_1024_CT_BYTES],
        secret_key: &MlKem1024SecretKey,
    ) -> Result<[u8; RIVIDE_ML_KEM_1024_SS_BYTES], RivideError> {
        let mut ss = [0u8; RIVIDE_ML_KEM_1024_SS_BYTES];

        let status = unsafe {
            rivide_ml_kem_1024_decaps(ss.as_mut_ptr(), ciphertext.as_ptr(), secret_key.0.as_ptr())
        };
        if let Err(err) = RivideError::from_status(status) {
            cleanse(&mut ss);
            return Err(err);
        }
        Ok(ss)
    }

    /// Decapsulates a 32-byte shared secret into an RAII zeroizing `MlKemSharedSecret` container.
    pub fn decapsulate_secret(
        ciphertext: &[u8; RIVIDE_ML_KEM_1024_CT_BYTES],
        secret_key: &MlKem1024SecretKey,
    ) -> Result<MlKemSharedSecret, RivideError> {
        Self::decapsulate(ciphertext, secret_key).map(MlKemSharedSecret)
    }
}
