//! Ephemeral-static X25519 key agreement with an HKDF-SHA256 data key.

use openssl::pkey::{Id, PKey};

use crate::error::{Result, crypto_error};

use super::{
    super::{
        DataCipher, Encapsulation, KeyEstablishment, KeyPair, Secret,
        key_utils::{
            agree, encode_keypair, ephemeral_x25519, hkdf, load_private_key, load_public_key,
        },
    },
    chacha20_poly1305::ChaCha20Poly1305,
};

const KEY_ESTABLISHMENT_ID: u16 = 2;
const KEY_NAME: &str = "X25519";
const HKDF_SALT: &[u8] = b"MUENC-X25519-HKDF-SHA256-v1";

pub struct X25519;

impl KeyEstablishment for X25519 {
    fn id(&self) -> u16 {
        KEY_ESTABLISHMENT_ID
    }

    fn name(&self) -> &'static str {
        KEY_NAME
    }

    fn default_cipher(&self) -> &'static dyn DataCipher {
        &ChaCha20Poly1305
    }

    fn generate_keypair(&self, passphrase: Option<&[u8]>) -> Result<KeyPair> {
        let key = PKey::generate_x25519().map_err(crypto_error("generating the key pair"))?;
        encode_keypair(&[key], passphrase)
    }

    fn encapsulate(&self, public_key_pem: &[u8]) -> Result<Encapsulation> {
        let recipient = load_public_key(public_key_pem, Id::X25519)?;
        let context = crypto_error("establishing the data key");
        let ephemeral = PKey::generate_x25519().map_err(&context)?;
        let key_material = ephemeral.raw_public_key().map_err(&context)?;
        let recipient_public = recipient.raw_public_key().map_err(&context)?;
        let shared = agree(&ephemeral, &recipient)?;
        let data_key = hkdf(HKDF_SALT, &shared, &[&key_material, &recipient_public])?;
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
        let recipient = load_private_key(private_key_pem, passphrase, Id::X25519, KEY_NAME)?;
        let ephemeral = ephemeral_x25519(key_material)?;
        let recipient_public = recipient
            .raw_public_key()
            .map_err(crypto_error("recovering the data key"))?;
        let shared = agree(&recipient, &ephemeral)?;
        hkdf(HKDF_SALT, &shared, &[key_material, &recipient_public])
    }
}
