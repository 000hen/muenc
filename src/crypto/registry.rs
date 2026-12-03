//! Maps CLI choices, header IDs, and public-key types to the algorithm implementations.

use clap::ValueEnum;
use openssl::pkey::{Id, PKey};

use crate::{
    error::{AppError, Result},
    file_format::FileHeader,
};

use super::{
    DataCipher, DecryptionMethod, EncryptionSession, KeyEstablishment,
    algorithms::{
        aes_256_gcm::Aes256Gcm, chacha20_poly1305::ChaCha20Poly1305, rsa_oaep::RsaOaep,
        x25519::X25519, x25519_mlkem768::X25519MlKem768,
    },
    key_utils::pem_blocks,
};

/// Key type of a generated key pair; the data cipher is chosen separately at encryption.
#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub enum KeyAlgorithm {
    /// RSA-OAEP-SHA256 key wrapping.
    #[value(name = "rsa", alias = "rsa-aes-256-gcm")]
    Rsa,
    /// X25519 key agreement with HKDF-SHA256.
    #[value(name = "x25519", alias = "x25519-chacha20-poly1305")]
    X25519,
    /// Hybrid post-quantum X25519 + ML-KEM-768 with HKDF-SHA256.
    #[value(name = "x25519-mlkem768", alias = "x25519-mlkem768-chacha20-poly1305")]
    X25519MlKem768,
}

impl KeyAlgorithm {
    pub fn key_establishment(self) -> &'static dyn KeyEstablishment {
        match self {
            Self::Rsa => &RsaOaep,
            Self::X25519 => &X25519,
            Self::X25519MlKem768 => &X25519MlKem768,
        }
    }
}

/// Data cipher selectable at encryption.
#[derive(Debug, Clone, Copy, Eq, PartialEq, ValueEnum)]
pub enum CipherAlgorithm {
    #[value(name = "aes-256-gcm")]
    Aes256Gcm,
    #[value(name = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl CipherAlgorithm {
    pub fn data_cipher(self) -> &'static dyn DataCipher {
        match self {
            Self::Aes256Gcm => &Aes256Gcm,
            Self::ChaCha20Poly1305 => &ChaCha20Poly1305,
        }
    }
}

/// Encrypts to the recipient key with `cipher`, or the key type's default cipher.
pub fn prepare_encryption(
    public_key_pem: &[u8],
    cipher: Option<CipherAlgorithm>,
) -> Result<EncryptionSession> {
    let key_establishment = key_establishment_for_public_key(public_key_pem)?;
    let cipher = cipher.map_or_else(
        || key_establishment.default_cipher(),
        CipherAlgorithm::data_cipher,
    );
    EncryptionSession::versioned(key_establishment, cipher, public_key_pem)
}

/// Two PEM blocks form a hybrid key; any other multi-block file is rejected rather than partly
/// used. The selected scheme validates the key file again in full.
fn key_establishment_for_public_key(
    public_key_pem: &[u8],
) -> Result<&'static dyn KeyEstablishment> {
    match pem_blocks(public_key_pem).len() {
        0 | 1 => {}
        2 => return Ok(&X25519MlKem768),
        _ => return Err(AppError::InvalidPublicKey),
    }
    let key = PKey::public_key_from_pem(public_key_pem).map_err(|_| AppError::InvalidPublicKey)?;
    match key.id() {
        Id::RSA => Ok(&RsaOaep),
        Id::X25519 => Ok(&X25519),
        _ => Err(AppError::UnsupportedPublicKeyAlgorithm),
    }
}

/// Looks up the key scheme and data cipher independently; every pairing is supported.
pub fn method_for_header(header: FileHeader) -> Result<DecryptionMethod> {
    let (header, chunk_size) = match header {
        FileHeader::Legacy => return Ok(DecryptionMethod::Legacy),
        FileHeader::Version1(header) => (header, None),
        FileHeader::Version2 { header, chunk_size } => (header, Some(chunk_size)),
    };
    let details = header.details;
    let key_establishment = KeyAlgorithm::value_variants()
        .iter()
        .map(|algorithm| algorithm.key_establishment())
        .find(|scheme| scheme.id() == details.key_establishment);
    let cipher = CipherAlgorithm::value_variants()
        .iter()
        .map(|algorithm| algorithm.data_cipher())
        .find(|cipher| cipher.id() == details.data_cipher);
    let (Some(key_establishment), Some(cipher)) = (key_establishment, cipher) else {
        return Err(AppError::UnsupportedAlgorithms {
            key_establishment: details.key_establishment,
            data_cipher: details.data_cipher,
        });
    };
    Ok(DecryptionMethod::Versioned {
        key_establishment,
        cipher,
        header,
        chunk_size,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use openssl::pkey::KeyType;

    use super::*;
    use crate::{compatibility::supported, file_format::read_header};

    #[test]
    fn omitted_cipher_preserves_the_original_pairings() {
        for (algorithm, cipher) in [
            (KeyAlgorithm::Rsa, CipherAlgorithm::Aes256Gcm),
            (KeyAlgorithm::X25519, CipherAlgorithm::ChaCha20Poly1305),
            (
                KeyAlgorithm::X25519MlKem768,
                CipherAlgorithm::ChaCha20Poly1305,
            ),
        ] {
            assert_eq!(
                algorithm.key_establishment().default_cipher().id(),
                cipher.data_cipher().id()
            );
        }
    }

    #[test]
    fn hybrid_public_keys_require_exactly_ml_kem_768_then_x25519() {
        if !supported(KeyAlgorithm::X25519MlKem768) {
            return;
        }
        let hybrid = X25519MlKem768
            .generate_keypair(None)
            .unwrap()
            .public_key_pem;
        let rsa = RsaOaep.generate_keypair(None).unwrap().public_key_pem;
        let blocks = pem_blocks(&hybrid);
        let (ml_kem, x25519) = (blocks[0], blocks[1]);
        // Older releases read only the first block, which must not be an X25519 key.
        assert!(
            PKey::public_key_from_pem(&hybrid)
                .unwrap()
                .is_a(KeyType::ML_KEM_768)
        );
        let session = prepare_encryption(&hybrid, None).unwrap();
        let Ok(FileHeader::Version2 { header, .. }) =
            read_header(&mut Cursor::new(&session.header))
        else {
            panic!("expected a version-2 header");
        };
        assert_eq!(
            (header.details.key_establishment, header.key_material.len()),
            (X25519MlKem768.id(), 1120)
        );
        let encapsulation = X25519MlKem768.encapsulate(&hybrid).unwrap();
        assert_eq!(
            (
                encapsulation.data_key.len(),
                encapsulation.key_material.len()
            ),
            (32, 1120)
        );
        for pem in [
            ml_kem.to_vec(),
            [x25519, ml_kem].concat(),
            [ml_kem, ml_kem].concat(),
            [ml_kem, &rsa].concat(),
            [&rsa, x25519].concat(),
        ] {
            assert!(matches!(
                prepare_encryption(&pem, None),
                Err(AppError::UnsupportedPublicKeyAlgorithm)
            ));
        }
        for pem in [
            [ml_kem, x25519, x25519].concat(),
            [ml_kem, x25519, b"\ntrailing"].concat(),
            [ml_kem, b"\nnot a key"].concat(),
            Vec::new(),
        ] {
            assert!(matches!(
                prepare_encryption(&pem, None),
                Err(AppError::InvalidPublicKey)
            ));
        }
    }
}
