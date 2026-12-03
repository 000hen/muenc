use openssl::rand::rand_bytes;

use crate::{
    error::{Result, crypto_error},
    file_format::{self, VersionedHeader},
};

use super::{
    AlgorithmDetails, CHUNK_SIZE, ChunkCipher, DataCipher, KeyEstablishment, NONCE_SIZE,
    StreamDecryptor, TAG_SIZE,
};

pub struct EncryptionSession {
    pub header: Vec<u8>,
    pub cipher: ChunkCipher,
}

impl EncryptionSession {
    pub(super) fn versioned(
        key_establishment: &dyn KeyEstablishment,
        cipher: &dyn DataCipher,
        public_key_pem: &[u8],
    ) -> Result<Self> {
        let encapsulation = key_establishment.encapsulate(public_key_pem)?;
        let details = AlgorithmDetails {
            key_establishment: key_establishment.id(),
            data_cipher: cipher.id(),
        };
        let mut nonce = vec![0; NONCE_SIZE];
        rand_bytes(&mut nonce).map_err(crypto_error("generating the encryption nonce"))?;
        let header = file_format::encode_chunked_header(
            details,
            &encapsulation.key_material,
            &nonce,
            TAG_SIZE,
            CHUNK_SIZE,
        );
        Ok(Self {
            cipher: ChunkCipher::new(
                cipher.openssl_cipher(),
                encapsulation.data_key,
                nonce,
                header.clone(),
            ),
            header,
        })
    }
}

pub enum Decryptor {
    Stream(StreamDecryptor),
    Chunked {
        cipher: ChunkCipher,
        chunk_size: usize,
    },
}

pub struct DecryptionSession {
    pub decryptor: Decryptor,
    pub header_size: usize,
}

impl DecryptionSession {
    pub(super) fn versioned(
        key_establishment: &dyn KeyEstablishment,
        cipher: &dyn DataCipher,
        header: VersionedHeader,
        chunk_size: Option<usize>,
        private_key_pem: &[u8],
        passphrase: Option<&[u8]>,
    ) -> Result<Self> {
        header.require_sizes(NONCE_SIZE, TAG_SIZE)?;
        let data_key =
            key_establishment.decapsulate(private_key_pem, passphrase, &header.key_material)?;
        let cipher = cipher.openssl_cipher();
        let header_size = header.authenticated_bytes.len();
        let decryptor = match chunk_size {
            Some(chunk_size) => Decryptor::Chunked {
                cipher: ChunkCipher::new(
                    cipher,
                    data_key,
                    header.nonce,
                    header.authenticated_bytes,
                ),
                chunk_size,
            },
            None => Decryptor::Stream(StreamDecryptor::new(
                cipher,
                &data_key,
                &header.nonce,
                &header.authenticated_bytes,
            )?),
        };
        Ok(Self {
            decryptor,
            header_size,
        })
    }
}
