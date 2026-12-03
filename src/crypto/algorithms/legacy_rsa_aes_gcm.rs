use std::io::Read;

use openssl::{cipher::Cipher, pkey::Id, rsa::Padding};

use crate::{
    error::{AppError, Result, crypto_error},
    file_format::{LEGACY_NONCE_SIZE, PREAMBLE_SIZE, read_field},
};

use super::{
    super::{DecryptionSession, Decryptor, Secret, StreamDecryptor, key_utils::load_private_key},
    rsa_oaep::{KEY_NAME, checked_data_key},
};

/// Decrypt-only support for RSA-OAEP (SHA-1) + AES-256-GCM files written before the versioned
/// header existed.
pub(crate) fn prepare_decryption(
    reader: &mut dyn Read,
    private_key_pem: &[u8],
    passphrase: Option<&[u8]>,
) -> Result<DecryptionSession> {
    let private_key = load_private_key(private_key_pem, passphrase, Id::RSA, KEY_NAME)?;
    let rsa = private_key
        .rsa()
        .map_err(crypto_error("reading the RSA private key"))?;
    let key_material = read_field(reader, rsa.size() as usize, "wrapped data key")?;
    let nonce = read_field(reader, LEGACY_NONCE_SIZE, "encryption nonce")?;
    let mut data_key = Secret::new(vec![0; rsa.size() as usize]);
    let written = rsa
        .private_decrypt(&key_material, &mut data_key, Padding::PKCS1_OAEP)
        .map_err(|_| AppError::AuthenticationFailed)?;
    data_key.truncate(written);
    let data_key = checked_data_key(data_key)?;
    Ok(DecryptionSession {
        decryptor: Decryptor::Stream(StreamDecryptor::new(
            Cipher::aes_256_gcm(),
            &data_key,
            &nonce,
            &[],
        )?),
        header_size: PREAMBLE_SIZE + key_material.len() + nonce.len(),
    })
}
