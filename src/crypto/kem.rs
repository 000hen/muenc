//! ML-KEM-768 operations that `openssl` does not expose safely. The only module allowed `unsafe`.
#![allow(unsafe_code)]

use std::ptr;

use foreign_types::ForeignType;
use openssl::{
    error::ErrorStack,
    pkey::{PKey, PKeyRef, Private, Public},
    pkey_ctx::PkeyCtx,
};
use openssl_sys as ffi;

use super::Secret;

pub const CIPHERTEXT_SIZE: usize = 1088;
const SHARED_SECRET_SIZE: usize = 32;

/// Fails at run time when the linked OpenSSL predates ML-KEM (3.5).
pub fn generate_ml_kem_768() -> Result<PKey<Private>, ErrorStack> {
    // SAFETY: the name is NUL-terminated; null selects the default library context and properties.
    let context = unsafe {
        ffi::EVP_PKEY_CTX_new_from_name(ptr::null_mut(), c"ML-KEM-768".as_ptr(), ptr::null())
    };
    if context.is_null() {
        return Err(ErrorStack::get());
    }
    // SAFETY: `context` is a fresh, uniquely owned EVP_PKEY_CTX.
    let mut context = unsafe { PkeyCtx::<()>::from_ptr(context) };
    context.keygen_init()?;
    context.keygen()
}

/// Encapsulates a fresh shared secret to `key`, returning `(ciphertext, shared_secret)`.
pub fn encapsulate(key: &PKeyRef<Public>) -> Result<(Vec<u8>, Secret), ErrorStack> {
    let context = PkeyCtx::new(key)?;
    let mut ciphertext = vec![0; CIPHERTEXT_SIZE];
    let mut secret = Secret::new(vec![0; SHARED_SECRET_SIZE]);
    let (mut ciphertext_len, mut secret_len) = (ciphertext.len(), secret.len());
    // SAFETY: `context` is live and both buffers are writable for the lengths passed.
    let done = unsafe {
        ffi::EVP_PKEY_encapsulate_init(context.as_ptr(), ptr::null()) > 0
            && ffi::EVP_PKEY_encapsulate(
                context.as_ptr(),
                ciphertext.as_mut_ptr(),
                &mut ciphertext_len,
                secret.as_mut_ptr(),
                &mut secret_len,
            ) > 0
    };
    if !done || ciphertext_len != CIPHERTEXT_SIZE || secret_len != SHARED_SECRET_SIZE {
        return Err(ErrorStack::get());
    }
    Ok((ciphertext, secret))
}

/// Recovers the shared secret for `ciphertext`. A modified ciphertext yields an unrelated secret
/// (implicit rejection) rather than an error.
pub fn decapsulate(key: &PKeyRef<Private>, ciphertext: &[u8]) -> Result<Secret, ErrorStack> {
    let context = PkeyCtx::new(key)?;
    let mut secret = Secret::new(vec![0; SHARED_SECRET_SIZE]);
    let mut secret_len = secret.len();
    // SAFETY: `context` is live, `secret` is writable and `ciphertext` readable for their lengths.
    let done = unsafe {
        ffi::EVP_PKEY_decapsulate_init(context.as_ptr(), ptr::null()) > 0
            && ffi::EVP_PKEY_decapsulate(
                context.as_ptr(),
                secret.as_mut_ptr(),
                &mut secret_len,
                ciphertext.as_ptr(),
                ciphertext.len(),
            ) > 0
    };
    if !done || secret_len != SHARED_SECRET_SIZE {
        return Err(ErrorStack::get());
    }
    Ok(secret)
}
