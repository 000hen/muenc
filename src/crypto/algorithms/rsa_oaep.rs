//! RSA-OAEP-SHA256 wrapping of a random data key.

use openssl::{
    encrypt::{Decrypter, Encrypter},
    hash::MessageDigest,
    pkey::{Id, PKey},
    rand::rand_bytes,
    rsa::{Padding, Rsa},
};

use crate::error::{AppError, Result, crypto_error};

use super::{
    super::{
        DATA_KEY_SIZE, DataCipher, Encapsulation, KeyEstablishment, KeyPair, Secret,
        key_utils::{encode_keypair, load_private_key, load_public_key},
    },
    aes_256_gcm::Aes256Gcm,
};

const KEY_ESTABLISHMENT_ID: u16 = 1;
pub(super) const KEY_NAME: &str = "RSA";
const RSA_KEY_BITS: u32 = 2048;

pub struct RsaOaep;

impl KeyEstablishment for RsaOaep {
    fn id(&self) -> u16 {
        KEY_ESTABLISHMENT_ID
    }

    fn name(&self) -> &'static str {
        KEY_NAME
    }

    fn default_cipher(&self) -> &'static dyn DataCipher {
        &Aes256Gcm
    }

    fn generate_keypair(&self, passphrase: Option<&[u8]>) -> Result<KeyPair> {
        let key = Rsa::generate(RSA_KEY_BITS)
            .and_then(PKey::from_rsa)
            .map_err(crypto_error("generating the key pair"))?;
        encode_keypair(&[key], passphrase)
    }

    fn encapsulate(&self, public_key_pem: &[u8]) -> Result<Encapsulation> {
        let public_key = load_public_key(public_key_pem, Id::RSA)?;
        let context = crypto_error("establishing the data key");
        let mut data_key = Secret::new(vec![0; DATA_KEY_SIZE]);
        rand_bytes(&mut data_key).map_err(&context)?;
        let mut encrypter = Encrypter::new(&public_key).map_err(&context)?;
        encrypter
            .set_rsa_padding(Padding::PKCS1_OAEP)
            .and_then(|()| encrypter.set_rsa_oaep_md(MessageDigest::sha256()))
            .and_then(|()| encrypter.set_rsa_mgf1_md(MessageDigest::sha256()))
            .map_err(&context)?;
        let mut key_material = vec![0; encrypter.encrypt_len(&data_key).map_err(&context)?];
        let written = encrypter
            .encrypt(&data_key, &mut key_material)
            .map_err(&context)?;
        key_material.truncate(written);
        Ok(Encapsulation {
            data_key,
            key_material,
        })
    }

    fn decapsulate(
        &self,
        private_key_pem: &[u8],
        passphrase: Option<&[u8]>,
        key_material: &[u8],
    ) -> Result<Secret> {
        let private_key = load_private_key(private_key_pem, passphrase, Id::RSA, KEY_NAME)?;
        let context = crypto_error("recovering the data key");
        let mut decrypter = Decrypter::new(&private_key).map_err(&context)?;
        decrypter
            .set_rsa_padding(Padding::PKCS1_OAEP)
            .and_then(|()| decrypter.set_rsa_oaep_md(MessageDigest::sha256()))
            .and_then(|()| decrypter.set_rsa_mgf1_md(MessageDigest::sha256()))
            .map_err(&context)?;
        let mut data_key = Secret::new(vec![0; private_key.size()]);
        let written = decrypter
            .decrypt(key_material, &mut data_key)
            .map_err(|_| AppError::AuthenticationFailed)?;
        data_key.truncate(written);
        checked_data_key(data_key)
    }
}

/// An unwrapped key of the wrong length can only come from a damaged or forged file.
pub(super) fn checked_data_key(data_key: Secret) -> Result<Secret> {
    if data_key.len() != DATA_KEY_SIZE {
        return Err(AppError::AuthenticationFailed);
    }
    Ok(data_key)
}
