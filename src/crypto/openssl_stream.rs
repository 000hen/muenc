use openssl::symm::{Cipher, Crypter, Mode};

use crate::{AppError, Result, crypto::TAG_SIZE};

/// Seals chunks independently; each nonce binds the chunk index and whether it is the last.
pub struct ChunkCipher {
    cipher: Cipher,
    data_key: Vec<u8>,
    nonce: Vec<u8>,
    header: Vec<u8>,
}

impl ChunkCipher {
    pub(crate) fn new(cipher: Cipher, data_key: Vec<u8>, nonce: Vec<u8>, header: Vec<u8>) -> Self {
        Self {
            cipher,
            data_key,
            nonce,
            header,
        }
    }

    /// Replaces `sealed` with the ciphertext followed by its authentication tag.
    pub fn seal(
        &self,
        index: u64,
        last: bool,
        plaintext: &[u8],
        sealed: &mut Vec<u8>,
    ) -> Result<()> {
        let mut crypter = self.crypter(Mode::Encrypt, index, last)?;
        sealed.resize(plaintext.len() + self.cipher.block_size() + TAG_SIZE, 0);
        let length = crypter
            .update(plaintext, sealed)
            .and_then(|count| Ok(count + crypter.finalize(&mut sealed[count..])?))
            .and_then(|length| {
                crypter
                    .get_tag(&mut sealed[length..length + TAG_SIZE])
                    .map(|()| length + TAG_SIZE)
            })
            .map_err(|error| AppError::crypto("encrypting file data", error))?;
        sealed.truncate(length);
        Ok(())
    }

    /// Replaces `plaintext` with the authenticated contents of `sealed`.
    pub fn open(
        &self,
        index: u64,
        last: bool,
        sealed: &[u8],
        plaintext: &mut Vec<u8>,
    ) -> Result<()> {
        let ciphertext_size = sealed.len().checked_sub(TAG_SIZE).ok_or_else(|| {
            AppError::InvalidFormat("missing or incomplete authentication tag".into())
        })?;
        let (ciphertext, tag) = sealed.split_at(ciphertext_size);
        let mut crypter = self.crypter(Mode::Decrypt, index, last)?;
        plaintext.resize(ciphertext_size + self.cipher.block_size(), 0);
        let count = crypter
            .update(ciphertext, plaintext)
            .and_then(|count| crypter.set_tag(tag).map(|()| count))
            .map_err(|error| AppError::crypto("decrypting file data", error))?;
        let length = count
            + crypter
                .finalize(&mut plaintext[count..])
                .map_err(|_| AppError::AuthenticationFailed)?;
        plaintext.truncate(length);
        Ok(())
    }

    fn crypter(&self, mode: Mode, index: u64, last: bool) -> Result<Crypter> {
        Crypter::new(
            self.cipher,
            mode,
            &self.data_key,
            Some(&self.chunk_nonce(index, last)),
        )
        .and_then(|mut crypter| crypter.aad_update(&self.header).map(|()| crypter))
        .map_err(|error| AppError::crypto("initializing the chunk cipher", error))
    }

    fn chunk_nonce(&self, index: u64, last: bool) -> Vec<u8> {
        let mut nonce = self.nonce.clone();
        let index_bytes = nonce.len() - 9..nonce.len() - 1;
        for (byte, index_byte) in nonce[index_bytes].iter_mut().zip(index.to_be_bytes()) {
            *byte ^= index_byte;
        }
        *nonce.last_mut().expect("nonce is not empty") ^= u8::from(last);
        nonce
    }
}

pub struct StreamDecryptor(Crypter);

impl StreamDecryptor {
    pub(crate) fn new(cipher: Cipher, data_key: &[u8], nonce: &[u8]) -> Result<Self> {
        Crypter::new(cipher, Mode::Decrypt, data_key, Some(nonce))
            .map(Self)
            .map_err(|error| AppError::crypto("initializing file decryption", error))
    }

    pub(crate) fn authenticate_header(&mut self, header: &[u8]) -> Result<()> {
        self.0
            .aad_update(header)
            .map_err(|error| AppError::crypto("authenticating the encrypted-file header", error))
    }

    pub fn update(&mut self, input: &[u8], output: &mut [u8]) -> Result<usize> {
        self.0
            .update(input, output)
            .map_err(|error| AppError::crypto("decrypting file data", error))
    }

    pub fn set_authentication_tag(&mut self, tag: &[u8]) -> Result<()> {
        self.0
            .set_tag(tag)
            .map_err(|error| AppError::crypto("setting the authentication tag", error))
    }

    pub fn finalize(&mut self, output: &mut [u8]) -> Result<usize> {
        self.0
            .finalize(output)
            .map_err(|_| AppError::AuthenticationFailed)
    }
}
