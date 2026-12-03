use openssl::{
    cipher::CipherRef,
    cipher_ctx::{CipherCtx, CipherCtxRef},
};

use crate::error::{AppError, Result, crypto_error};

use super::{Secret, TAG_SIZE};

/// Seals chunks independently; each nonce binds the chunk index and whether it is the last.
pub struct ChunkCipher {
    cipher: &'static CipherRef,
    key: Secret,
    nonce: Vec<u8>,
    aad: Vec<u8>,
}

impl ChunkCipher {
    pub fn new(cipher: &'static CipherRef, key: Secret, nonce: Vec<u8>, aad: Vec<u8>) -> Self {
        Self {
            cipher,
            key,
            nonce,
            aad,
        }
    }

    /// Seals `buffer` in place and appends its tag, or authenticates it and strips the tag.
    pub fn apply(&self, seal: bool, index: u64, last: bool, buffer: &mut Vec<u8>) -> Result<()> {
        let mut nonce = self.nonce.clone();
        let end = nonce.len() - 1;
        for (byte, mask) in nonce[end - 8..].iter_mut().zip(index.to_be_bytes()) {
            *byte ^= mask;
        }
        nonce[end] ^= u8::from(last);
        let length = match seal {
            true => buffer.len(),
            false => buffer.len().checked_sub(TAG_SIZE).ok_or_else(|| {
                AppError::InvalidFormat("missing or incomplete authentication tag".into())
            })?,
        };
        let mut context = cipher_context(self.cipher, &self.key, &nonce, &self.aad, seal)?;
        context
            .cipher_update_inplace(&mut buffer[..length], length)
            .map_err(crypto_error("processing file data"))?;
        if seal {
            context
                .cipher_final(&mut [])
                .map_err(crypto_error("encrypting file data"))?;
            buffer.resize(length + TAG_SIZE, 0);
            context
                .tag(&mut buffer[length..])
                .map_err(crypto_error("encrypting file data"))?;
        } else {
            let tag = buffer.split_off(length);
            verify_tag(context, &tag)?;
        }
        Ok(())
    }
}

/// Decrypts one AEAD stream whose tag is verified only after all ciphertext has been processed.
pub struct StreamDecryptor(CipherCtx);

impl StreamDecryptor {
    pub(super) fn new(cipher: &CipherRef, key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<Self> {
        cipher_context(cipher, key, nonce, aad, false).map(Self)
    }

    pub fn update(&mut self, buffer: &mut [u8]) -> Result<()> {
        let length = buffer.len();
        self.0
            .cipher_update_inplace(buffer, length)
            .map_err(crypto_error("decrypting file data"))?;
        Ok(())
    }

    pub fn finish(self, tag: &[u8]) -> Result<()> {
        verify_tag(self.0, tag)
    }
}

/// An AEAD context with `aad` already absorbed.
fn cipher_context(
    cipher: &CipherRef,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    seal: bool,
) -> Result<CipherCtx> {
    let init = match seal {
        true => CipherCtxRef::encrypt_init,
        false => CipherCtxRef::decrypt_init,
    };
    let mut context = CipherCtx::new().map_err(crypto_error("initializing the data cipher"))?;
    init(&mut context, Some(cipher), None, None)
        .and_then(|()| context.set_iv_length(nonce.len()))
        .and_then(|()| init(&mut context, None, Some(key), Some(nonce)))
        .and_then(|()| context.cipher_update(aad, None).map(drop))
        .map_err(crypto_error("initializing the data cipher"))?;
    Ok(context)
}

fn verify_tag(mut context: CipherCtx, tag: &[u8]) -> Result<()> {
    if tag.len() != TAG_SIZE {
        return Err(AppError::InvalidFormat(
            "missing or incomplete authentication tag".into(),
        ));
    }
    context
        .set_tag(tag)
        .map_err(crypto_error("setting the authentication tag"))?;
    context
        .cipher_final(&mut [])
        .map_err(|_| AppError::AuthenticationFailed)?;
    Ok(())
}
