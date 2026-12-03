//! Hybrid X25519 + ML-KEM-768 key establishment; the data key stays secret if either holds.
//!
//! Key files hold two PEM blocks, ML-KEM-768 first, so versions that read only the first block
//! reject hybrid public keys instead of encrypting to X25519 alone.

use openssl::pkey::{HasPublic, Id, KeyType, PKey, PKeyRef};
use zeroize::Zeroizing;

use crate::error::{AppError, Result, crypto_error};

use super::{
    super::{
        DataCipher, Encapsulation, KeyEstablishment, KeyPair, Secret, kem,
        key_utils::{
            agree, encode_keypair, ephemeral_x25519, hkdf, load_private_key, parse_private_key,
            pem_blocks,
        },
    },
    chacha20_poly1305::ChaCha20Poly1305,
};

const KEY_ESTABLISHMENT_ID: u16 = 3;
const KEY_NAME: &str = "ML-KEM-768 + X25519";
const HKDF_SALT: &[u8] = b"MUENC-X25519MLKEM768-HKDF-SHA256-v1";
const X25519_PUBLIC_KEY_SIZE: usize = 32;
const MIN_OPENSSL_VERSION: i64 = 0x3050_0000;
const MIN_OPENSSL_VERSION_NAME: &str = "3.5";
const KEY_MATERIAL_SIZE: usize = kem::CIPHERTEXT_SIZE + X25519_PUBLIC_KEY_SIZE;

pub struct X25519MlKem768;

impl KeyEstablishment for X25519MlKem768 {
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
        require_ml_kem_support()?;
        let context = crypto_error("generating the key pair");
        let ml_kem = kem::generate_ml_kem_768().map_err(&context)?;
        let x25519 = PKey::generate_x25519().map_err(&context)?;
        encode_keypair(&[ml_kem, x25519], passphrase)
    }

    /// Encapsulates to a hybrid public-key file of exactly two PEM blocks: ML-KEM-768, X25519.
    fn encapsulate(&self, public_key_pem: &[u8]) -> Result<Encapsulation> {
        require_ml_kem_support()?;
        let [ml_kem, x25519] = pem_blocks(public_key_pem)[..] else {
            return Err(AppError::InvalidPublicKey);
        };
        let ml_kem = PKey::public_key_from_pem(ml_kem).map_err(|_| AppError::InvalidPublicKey)?;
        let x25519 = PKey::public_key_from_pem(x25519).map_err(|_| AppError::InvalidPublicKey)?;
        if !ml_kem.is_a(KeyType::ML_KEM_768) || x25519.id() != Id::X25519 {
            return Err(AppError::UnsupportedPublicKeyAlgorithm);
        }
        let context = crypto_error("establishing the data key");
        let (mut key_material, ml_kem_secret) = kem::encapsulate(&ml_kem).map_err(&context)?;
        let ephemeral = PKey::generate_x25519().map_err(&context)?;
        let x25519_secret = agree(&ephemeral, &x25519)?;
        key_material.extend(ephemeral.raw_public_key().map_err(&context)?);
        let data_key = hybrid_data_key(
            &ml_kem_secret,
            &x25519_secret,
            &key_material,
            &ml_kem,
            &x25519,
        )?;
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
        require_ml_kem_support()?;
        if key_material.len() != KEY_MATERIAL_SIZE {
            return Err(AppError::InvalidFormat(format!(
                "{KEY_NAME} key-establishment material must be {KEY_MATERIAL_SIZE} bytes"
            )));
        }
        let (ciphertext, ephemeral) = key_material.split_at(kem::CIPHERTEXT_SIZE);
        let blocks = pem_blocks(private_key_pem);
        let ml_kem = parse_private_key(blocks.first().copied().unwrap_or_default(), passphrase)?;
        let [_, x25519] = blocks[..] else {
            return Err(AppError::KeyAlgorithmMismatch { expected: KEY_NAME });
        };
        if !ml_kem.is_a(KeyType::ML_KEM_768) {
            return Err(AppError::KeyAlgorithmMismatch { expected: KEY_NAME });
        }
        let x25519 = load_private_key(x25519, passphrase, Id::X25519, KEY_NAME)?;
        let ephemeral = ephemeral_x25519(ephemeral)?;
        // Implicit rejection: a modified ciphertext yields an unrelated secret that fails the tag.
        let ml_kem_secret = kem::decapsulate(&ml_kem, ciphertext)
            .map_err(crypto_error("recovering the data key"))?;
        let x25519_secret = agree(&x25519, &ephemeral)?;
        hybrid_data_key(
            &ml_kem_secret,
            &x25519_secret,
            key_material,
            &ml_kem,
            &x25519,
        )
    }
}

/// Reports an outdated OpenSSL by version instead of as a malformed key or failed operation.
fn require_ml_kem_support() -> Result<()> {
    if openssl::version::number() >= MIN_OPENSSL_VERSION {
        return Ok(());
    }
    Err(AppError::OpenSslVersionMismatch {
        algorithm: KEY_NAME,
        required: MIN_OPENSSL_VERSION_NAME,
        found: openssl::version::version(),
    })
}

/// HKDF-SHA256 over both shared secrets, bound to the key material and both recipient public keys.
fn hybrid_data_key<T: HasPublic>(
    ml_kem_secret: &[u8],
    x25519_secret: &[u8],
    key_material: &[u8],
    ml_kem: &PKeyRef<T>,
    x25519: &PKeyRef<T>,
) -> Result<Secret> {
    let context = crypto_error("reading the recipient public keys");
    let ml_kem_public = ml_kem.raw_public_key().map_err(&context)?;
    let x25519_public = x25519.raw_public_key().map_err(&context)?;
    let secret = Zeroizing::new([ml_kem_secret, x25519_secret].concat());
    hkdf(
        HKDF_SALT,
        &secret,
        &[key_material, &ml_kem_public, &x25519_public],
    )
}

#[cfg(test)]
mod tests {
    use super::{super::x25519::X25519, *};
    use crate::{compatibility::supported, crypto::KeyAlgorithm};

    #[test]
    fn outdated_openssl_is_reported_by_version() {
        let result = X25519MlKem768.generate_keypair(None);
        if supported(KeyAlgorithm::X25519MlKem768) {
            assert!(result.is_ok());
        } else {
            assert!(matches!(
                result,
                Err(AppError::OpenSslVersionMismatch { .. })
            ));
        }
    }

    #[test]
    fn hybrid_private_keys_require_exactly_ml_kem_768_then_x25519() {
        if !supported(KeyAlgorithm::X25519MlKem768) {
            return;
        }
        let KeyPair {
            private_key_pem: hybrid,
            public_key_pem: public,
        } = X25519MlKem768.generate_keypair(None).unwrap();
        let x25519_only = X25519.generate_keypair(None).unwrap().private_key_pem;
        let material = X25519MlKem768.encapsulate(&public).unwrap().key_material;
        let blocks = pem_blocks(&hybrid);
        let decapsulate = |pem: &[u8]| X25519MlKem768.decapsulate(pem, None, &material);
        for pem in [
            x25519_only.to_vec(),
            blocks[0].to_vec(),
            [blocks[1], blocks[0]].concat(),
            [blocks[0], blocks[0]].concat(),
            [blocks[0], blocks[1], &x25519_only].concat(),
            [blocks[0], blocks[1], b"\ntrailing"].concat(),
        ] {
            assert!(matches!(
                decapsulate(&pem),
                Err(AppError::KeyAlgorithmMismatch { .. })
            ));
        }
        assert!(matches!(decapsulate(b""), Err(AppError::InvalidPrivateKey)));
        for length in [material.len() - 1, material.len() + 1] {
            let mut resized = material.clone();
            resized.resize(length, 0);
            let error = X25519MlKem768.decapsulate(&hybrid, None, &resized);
            assert!(matches!(error, Err(AppError::InvalidFormat(_))));
        }
    }
}
