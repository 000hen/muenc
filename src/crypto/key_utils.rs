//! PEM handling, key loading, and the X25519 and HKDF steps shared by key schemes.

use openssl::{
    derive::Deriver,
    md::Md,
    pkey::{HasPrivate, HasPublic, Id, PKey, PKeyRef, Private, Public},
    pkey_ctx::PkeyCtx,
    symm::Cipher,
};
use zeroize::Zeroizing;

use crate::error::{AppError, Result, crypto_error};

use super::{DATA_KEY_SIZE, KeyPair, Secret};

/// Detects passphrase-protected PEM without calling OpenSSL, which could prompt on the terminal.
pub fn is_encrypted_pem(pem: &[u8]) -> bool {
    pem.windows(9).any(|part| part == b"ENCRYPTED")
}

/// Splits PEM text after each `-----END ...-----`; trailing non-whitespace becomes an extra block
/// so callers can reject it.
pub fn pem_blocks(mut pem: &[u8]) -> Vec<&[u8]> {
    let find = |haystack: &[u8], needle: &[u8]| {
        haystack
            .windows(needle.len())
            .position(|part| part == needle)
    };
    let mut blocks = Vec::new();
    while let Some(start) = find(pem, b"-----END ") {
        let Some(close) = find(&pem[start + 9..], b"-----") else {
            break;
        };
        let (block, rest) = pem.split_at(start + 9 + close + 5);
        blocks.push(block);
        pem = rest;
    }
    if !pem.iter().all(u8::is_ascii_whitespace) {
        blocks.push(pem);
    }
    blocks
}

/// Encodes PKCS#8 private keys, encrypted with AES-256-CBC under `passphrase` when given, and
/// their public keys, each concatenated in order.
pub fn encode_keypair(keys: &[PKey<Private>], passphrase: Option<&[u8]>) -> Result<KeyPair> {
    let mut private = Vec::with_capacity(keys.len());
    let mut public_key_pem = Vec::new();
    for key in keys {
        let encoded = match passphrase {
            Some(passphrase) => {
                key.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), passphrase)
            }
            None => key.private_key_to_pem_pkcs8(),
        };
        private.push(Zeroizing::new(
            encoded.map_err(crypto_error("encoding the private key"))?,
        ));
        public_key_pem.extend(
            key.public_key_to_pem()
                .map_err(crypto_error("encoding the public key"))?,
        );
    }
    // One exact allocation, so no unzeroized copy of a private key is left behind.
    let private_key_pem = Zeroizing::new(
        private
            .iter()
            .map(|pem| &pem[..])
            .collect::<Vec<_>>()
            .concat(),
    );
    Ok(KeyPair {
        private_key_pem,
        public_key_pem,
    })
}

/// Parses a single-block public-key file of type `expected_id`.
pub fn load_public_key(pem: &[u8], expected_id: Id) -> Result<PKey<Public>> {
    if pem_blocks(pem).len() > 1 {
        return Err(AppError::InvalidPublicKey);
    }
    let key = PKey::public_key_from_pem(pem).map_err(|_| AppError::InvalidPublicKey)?;
    if key.id() != expected_id {
        return Err(AppError::UnsupportedPublicKeyAlgorithm);
    }
    Ok(key)
}

pub fn parse_private_key(pem: &[u8], passphrase: Option<&[u8]>) -> Result<PKey<Private>> {
    match passphrase {
        Some(passphrase) => PKey::private_key_from_pem_passphrase(pem, passphrase)
            .map_err(|_| AppError::InvalidPassphrase),
        None => PKey::private_key_from_pem(pem).map_err(|_| AppError::InvalidPrivateKey),
    }
}

pub fn load_private_key(
    pem: &[u8],
    passphrase: Option<&[u8]>,
    expected_id: Id,
    expected_name: &'static str,
) -> Result<PKey<Private>> {
    let key = parse_private_key(pem, passphrase)?;
    if key.id() != expected_id {
        return Err(AppError::KeyAlgorithmMismatch {
            expected: expected_name,
        });
    }
    Ok(key)
}

pub fn ephemeral_x25519(raw: &[u8]) -> Result<PKey<Public>> {
    PKey::public_key_from_raw_bytes(raw, Id::X25519)
        .map_err(|_| AppError::InvalidFormat("invalid ephemeral X25519 public key".into()))
}

/// X25519 agreement; an all-zero result means a low-order peer key and is rejected.
pub fn agree<T: HasPrivate, U: HasPublic>(
    private: &PKeyRef<T>,
    peer: &PKeyRef<U>,
) -> Result<Secret> {
    let mut deriver = Deriver::new(private).map_err(crypto_error("X25519 key agreement"))?;
    deriver
        .set_peer(peer)
        .map_err(crypto_error("X25519 key agreement"))?;
    let shared = Zeroizing::new(
        deriver
            .derive_to_vec()
            .map_err(crypto_error("X25519 key agreement"))?,
    );
    if shared.iter().all(|byte| *byte == 0) {
        return Err(AppError::AuthenticationFailed);
    }
    Ok(shared)
}

/// HKDF-SHA256 with the `info` parts concatenated in order. Concatenated here because repeated
/// `add_hkdf_info` replaces instead of appending in some OpenSSL 3.0 releases.
pub fn hkdf(salt: &[u8], secret: &[u8], info: &[&[u8]]) -> Result<Secret> {
    let context = crypto_error("deriving the data key");
    let mut hkdf = PkeyCtx::new_id(Id::HKDF).map_err(&context)?;
    hkdf.derive_init()
        .and_then(|()| hkdf.set_hkdf_md(Md::sha256()))
        .and_then(|()| hkdf.set_hkdf_key(secret))
        .and_then(|()| hkdf.set_hkdf_salt(salt))
        .and_then(|()| hkdf.add_hkdf_info(&info.concat()))
        .map_err(&context)?;
    let mut data_key = Secret::new(vec![0; DATA_KEY_SIZE]);
    hkdf.derive(Some(&mut data_key)).map_err(&context)?;
    Ok(data_key)
}
