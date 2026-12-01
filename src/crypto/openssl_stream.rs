use openssl::cipher::{self, CipherRef};
use openssl::cipher_ctx::{CipherCtx, CipherCtxRef};
use openssl::error::ErrorStack;
use openssl::symm::Cipher;

use crate::{AppError, Result};

/// Seals chunks independently; each nonce binds the chunk index and whether it is the last.
pub struct ChunkCipher {
    cipher: &'static CipherRef,
    data_key: Vec<u8>,
    nonce: Vec<u8>,
    header: Vec<u8>,
}

impl ChunkCipher {
    pub(crate) fn new(cipher: Cipher, data_key: Vec<u8>, nonce: Vec<u8>, header: Vec<u8>) -> Self {
        Self {
            cipher: evp_cipher(cipher),
            data_key,
            nonce,
            header,
        }
    }

    pub fn seal(&self, index: u64, last: bool, data: &mut [u8], tag: &mut [u8]) -> Result<()> {
        let mut context = self
            .context(index, last, CipherCtxRef::encrypt_init)
            .map_err(|error| AppError::crypto("initializing chunk encryption", error))?;
        update_in_place(&mut context, data)
            .and_then(|()| context.cipher_final(&mut []))
            .and_then(|_| context.tag(tag))
            .map_err(|error| AppError::crypto("encrypting file data", error))
    }

    pub fn open(&self, index: u64, last: bool, data: &mut [u8], tag: &[u8]) -> Result<()> {
        let mut context = self
            .context(index, last, CipherCtxRef::decrypt_init)
            .map_err(|error| AppError::crypto("initializing chunk decryption", error))?;
        update_in_place(&mut context, data)
            .and_then(|()| context.set_tag(tag))
            .map_err(|error| AppError::crypto("decrypting file data", error))?;
        context
            .cipher_final(&mut [])
            .map(drop)
            .map_err(|_| AppError::AuthenticationFailed)
    }

    fn context(
        &self,
        index: u64,
        last: bool,
        init: Init,
    ) -> std::result::Result<CipherCtx, ErrorStack> {
        let mut nonce = self.nonce.clone();
        let counter = nonce.len() - 9..nonce.len() - 1;
        for (byte, index_byte) in nonce[counter].iter_mut().zip(index.to_be_bytes()) {
            *byte ^= index_byte;
        }
        *nonce.last_mut().expect("nonce is not empty") ^= u8::from(last);

        let mut context = new_context(self.cipher, &self.data_key, &nonce, init)?;
        context.cipher_update(&self.header, None)?;
        Ok(context)
    }
}

/// Decrypts version-1 and legacy files, which are a single AEAD stream.
pub struct StreamDecryptor(CipherCtx);

impl StreamDecryptor {
    pub(crate) fn new(cipher: Cipher, data_key: &[u8], nonce: &[u8]) -> Result<Self> {
        new_context(
            evp_cipher(cipher),
            data_key,
            nonce,
            CipherCtxRef::decrypt_init,
        )
        .map(Self)
        .map_err(|error| AppError::crypto("initializing file decryption", error))
    }

    pub(crate) fn authenticate_header(&mut self, header: &[u8]) -> Result<()> {
        self.0
            .cipher_update(header, None)
            .map(drop)
            .map_err(|error| AppError::crypto("authenticating the encrypted-file header", error))
    }

    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize> {
        self.0
            .cipher_update(input, Some(output))
            .map_err(|error| AppError::crypto("decrypting file data", error))
    }

    pub fn update_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        update_in_place(&mut self.0, data)
            .map_err(|error| AppError::crypto("decrypting file data", error))
    }

    pub fn set_authentication_tag(&mut self, tag: &[u8]) -> Result<()> {
        self.0
            .set_tag(tag)
            .map_err(|error| AppError::crypto("setting the authentication tag", error))
    }

    pub fn finalize(&mut self, output: &mut [u8]) -> Result<usize> {
        self.0
            .cipher_final(output)
            .map_err(|_| AppError::AuthenticationFailed)
    }
}

fn evp_cipher(cipher: Cipher) -> &'static CipherRef {
    cipher::Cipher::from_nid(cipher.nid()).expect("data ciphers are built into OpenSSL")
}

type Init = fn(
    &mut CipherCtxRef,
    Option<&CipherRef>,
    Option<&[u8]>,
    Option<&[u8]>,
) -> std::result::Result<(), ErrorStack>;

fn new_context(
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
