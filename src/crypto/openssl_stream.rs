use openssl::cipher::CipherRef;
use openssl::cipher_ctx::{CipherCtx, CipherCtxRef};
use openssl::error::ErrorStack;

use crate::{AppError, Result};

/// Data ciphers are stream AEADs, so ciphertext and plaintext are the same length and every
/// chunk is transformed in place.
pub struct StreamEncryptor(CipherCtx);

impl StreamEncryptor {
    pub(crate) fn new(cipher: &CipherRef, data_key: &[u8], nonce: &[u8]) -> Result<Self> {
        init(cipher, data_key, nonce, CipherCtxRef::encrypt_init)
            .map(Self)
            .map_err(|error| AppError::crypto("initializing file encryption", error))
    }

    pub(crate) fn authenticate_header(&mut self, header: &[u8]) -> Result<()> {
        self.0
            .cipher_update(header, None)
            .map(drop)
            .map_err(|error| AppError::crypto("authenticating the encrypted-file header", error))
    }

    pub fn update(&mut self, data: &mut [u8]) -> Result<()> {
        update_in_place(&mut self.0, data)
            .map_err(|error| AppError::crypto("encrypting file data", error))
    }

    pub fn finalize(&mut self, tag: &mut [u8]) -> Result<()> {
        self.0
            .cipher_final(&mut [])
            .map_err(|error| AppError::crypto("finalizing file encryption", error))?;
        self.0
            .tag(tag)
            .map_err(|error| AppError::crypto("reading the authentication tag", error))
    }
}

pub struct StreamDecryptor(CipherCtx);

impl StreamDecryptor {
    pub(crate) fn new(cipher: &CipherRef, data_key: &[u8], nonce: &[u8]) -> Result<Self> {
        init(cipher, data_key, nonce, CipherCtxRef::decrypt_init)
            .map(Self)
            .map_err(|error| AppError::crypto("initializing file decryption", error))
    }

    pub(crate) fn authenticate_header(&mut self, header: &[u8]) -> Result<()> {
        self.0
            .cipher_update(header, None)
            .map(drop)
            .map_err(|error| AppError::crypto("authenticating the encrypted-file header", error))
    }

    pub fn update(&mut self, data: &mut [u8]) -> Result<()> {
        update_in_place(&mut self.0, data)
            .map_err(|error| AppError::crypto("decrypting file data", error))
    }

    pub fn finalize(&mut self, tag: &[u8]) -> Result<()> {
        self.0
            .set_tag(tag)
            .map_err(|error| AppError::crypto("setting the authentication tag", error))?;
        self.0
            .cipher_final(&mut [])
            .map(drop)
            .map_err(|_| AppError::AuthenticationFailed)
    }
}

type Init = fn(
    &mut CipherCtxRef,
    Option<&CipherRef>,
    Option<&[u8]>,
    Option<&[u8]>,
) -> std::result::Result<(), ErrorStack>;

fn init(
    cipher: &CipherRef,
    data_key: &[u8],
    nonce: &[u8],
    init: Init,
) -> std::result::Result<CipherCtx, ErrorStack> {
    let mut context = CipherCtx::new()?;
    init(&mut context, Some(cipher), None, None)?;
    context.set_iv_length(nonce.len())?;
    init(&mut context, None, Some(data_key), Some(nonce))?;
    Ok(context)
}

fn update_in_place(
    context: &mut CipherCtx,
    data: &mut [u8],
) -> std::result::Result<(), ErrorStack> {
    let length = data.len();
    let written = context.cipher_update_inplace(data, length)?;
    debug_assert_eq!(written, length);
    Ok(())
}
