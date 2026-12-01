use std::io::Read;

use crate::{AppError, Result, crypto::AlgorithmDetails};

pub const PREAMBLE_SIZE: usize = 13;
pub const LEGACY_VERSION: u16 = 0;
pub const VERSION_1: u16 = 1;
pub const CURRENT_VERSION: u16 = 2;
pub const MAGIC_PREFIX: &[u8; 11] = b"\0\0\0\0MUENC\0\0";
pub const LEGACY_MAGIC: &[u8; PREAMBLE_SIZE] = b"\0\0\0\0MUENC\0\0\0\0";

pub const LEGACY_NONCE_SIZE: usize = 16;
pub const LEGACY_TAG_SIZE: usize = 16;

const VERSIONED_METADATA_SIZE: usize = 12;
const MAX_KEY_MATERIAL_SIZE: usize = 16 * 1024 * 1024;
const MAX_NONCE_SIZE: usize = 64;
const MAX_TAG_SIZE: usize = 64;
const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Parsed framing before any method-specific private-key operation.
pub enum FileHeader {
    Legacy,
    Versioned(VersionedHeader),
}

impl FileHeader {
    pub(crate) fn versioned(self, nonce_size: usize, tag_size: usize) -> Result<VersionedHeader> {
        let Self::Versioned(header) = self else {
            return Err(AppError::InvalidFormat(
                "method requires a versioned header".into(),
            ));
        };
        if header.nonce.len() != nonce_size || header.tag_size != tag_size {
            return Err(AppError::InvalidFormat(format!(
                "method requires a {nonce_size}-byte nonce and {tag_size}-byte authentication tag"
            )));
        }
        Ok(header)
    }
}

pub struct VersionedHeader {
    pub details: AlgorithmDetails,
    pub key_material: Vec<u8>,
    pub nonce: Vec<u8>,
    pub tag_size: usize,
    /// Plaintext bytes per chunk; `None` for version 1, which is one AEAD stream.
    pub chunk_size: Option<usize>,
    pub authenticated_bytes: Vec<u8>,
}

pub fn preamble(version: u16) -> [u8; PREAMBLE_SIZE] {
    let mut bytes = [0_u8; PREAMBLE_SIZE];
    bytes[..MAGIC_PREFIX.len()].copy_from_slice(MAGIC_PREFIX);
    bytes[MAGIC_PREFIX.len()..].copy_from_slice(&version.to_be_bytes());
    bytes
}

pub fn read_header(reader: &mut dyn Read) -> Result<FileHeader> {
    let mut bytes = [0_u8; PREAMBLE_SIZE];
    read_format_exact(reader, &mut bytes, "missing or incomplete format preamble")?;
    if &bytes[..MAGIC_PREFIX.len()] != MAGIC_PREFIX {
        return Err(AppError::InvalidFormat(
            "magic number does not match this program".into(),
        ));
    }
    let version = u16::from_be_bytes([bytes[MAGIC_PREFIX.len()], bytes[MAGIC_PREFIX.len() + 1]]);
    match version {
        LEGACY_VERSION => Ok(FileHeader::Legacy),
        VERSION_1 | CURRENT_VERSION => Ok(FileHeader::Versioned(read_versioned_header(
            reader, version,
        )?)),
        version => Err(AppError::InvalidFormat(format!(
            "unsupported format version {version}"
        ))),
    }
}

/// Encodes a current-version header for our own methods, whose sizes are fixed or bounded by
/// the RSA modulus.
pub fn encode_versioned_header(
    details: AlgorithmDetails,
    key_material: &[u8],
    nonce: &[u8],
    tag_size: usize,
    chunk_size: usize,
) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(
        PREAMBLE_SIZE + VERSIONED_METADATA_SIZE + key_material.len() + nonce.len() + 4,
    );
    encoded.extend_from_slice(&preamble(CURRENT_VERSION));
    encoded.extend_from_slice(&details.key_establishment.to_be_bytes());
    encoded.extend_from_slice(&details.data_cipher.to_be_bytes());
    encoded.extend_from_slice(&(key_material.len() as u32).to_be_bytes());
    encoded.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
    encoded.extend_from_slice(&(tag_size as u16).to_be_bytes());
    encoded.extend_from_slice(key_material);
    encoded.extend_from_slice(nonce);
    encoded.extend_from_slice(&(chunk_size as u32).to_be_bytes());
    encoded
}

fn read_versioned_header(reader: &mut dyn Read, version: u16) -> Result<VersionedHeader> {
    let mut metadata = [0_u8; VERSIONED_METADATA_SIZE];
    read_format_exact(
        reader,
        &mut metadata,
        "missing or incomplete versioned header",
    )?;
    let details = AlgorithmDetails {
        key_establishment: u16::from_be_bytes([metadata[0], metadata[1]]),
        data_cipher: u16::from_be_bytes([metadata[2], metadata[3]]),
    };
    let key_material_len =
        u32::from_be_bytes([metadata[4], metadata[5], metadata[6], metadata[7]]) as usize;
    let nonce_len = u16::from_be_bytes([metadata[8], metadata[9]]) as usize;
    let tag_size = u16::from_be_bytes([metadata[10], metadata[11]]) as usize;
    validate_lengths(key_material_len, nonce_len, tag_size)?;

    let mut key_material = vec![0_u8; key_material_len];
    read_format_exact(
        reader,
        &mut key_material,
        "missing or incomplete key-establishment material",
    )?;
    let mut nonce = vec![0_u8; nonce_len];
    read_format_exact(reader, &mut nonce, "missing or incomplete encryption nonce")?;
    let mut chunk_size_bytes = [0_u8; 4];
    let chunk_size = if version == VERSION_1 {
        None
    } else {
        read_format_exact(
            reader,
            &mut chunk_size_bytes,
            "missing or incomplete chunk size",
        )?;
        let chunk_size = u32::from_be_bytes(chunk_size_bytes) as usize;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(AppError::InvalidFormat(format!(
                "invalid chunk size {chunk_size}"
            )));
        }
        Some(chunk_size)
    };

    let mut authenticated_bytes = Vec::with_capacity(
        PREAMBLE_SIZE + VERSIONED_METADATA_SIZE + key_material_len + nonce_len + 4,
    );
    authenticated_bytes.extend_from_slice(&preamble(version));
    authenticated_bytes.extend_from_slice(&metadata);
    authenticated_bytes.extend_from_slice(&key_material);
    authenticated_bytes.extend_from_slice(&nonce);
    if chunk_size.is_some() {
        authenticated_bytes.extend_from_slice(&chunk_size_bytes);
    }
    Ok(VersionedHeader {
        details,
        key_material,
        nonce,
        tag_size,
        chunk_size,
        authenticated_bytes,
    })
}

pub fn read_format_exact(
    reader: &mut dyn Read,
    buffer: &mut [u8],
    message: &'static str,
) -> Result<()> {
    reader.read_exact(buffer).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            AppError::InvalidFormat(message.into())
        } else {
            AppError::io("read the encrypted file", "<input>", error)
        }
    })
}

fn validate_lengths(key_material_len: usize, nonce_len: usize, tag_size: usize) -> Result<()> {
    if key_material_len == 0 || key_material_len > MAX_KEY_MATERIAL_SIZE {
        return Err(AppError::InvalidFormat(format!(
            "invalid key-material length {key_material_len}"
        )));
    }
    if nonce_len == 0 || nonce_len > MAX_NONCE_SIZE {
        return Err(AppError::InvalidFormat(format!(
            "invalid nonce length {nonce_len}"
        )));
    }
    if tag_size == 0 || tag_size > MAX_TAG_SIZE {
        return Err(AppError::InvalidFormat(format!(
            "invalid authentication-tag length {tag_size}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    const DETAILS: AlgorithmDetails = AlgorithmDetails {
        key_establishment: 2,
        data_cipher: 2,
    };

    #[test]
    fn legacy_preamble_is_version_zero() {
        assert_eq!(preamble(LEGACY_VERSION), *LEGACY_MAGIC);
        assert!(matches!(
            read_header(&mut Cursor::new(LEGACY_MAGIC)),
            Ok(FileHeader::Legacy)
        ));
    }

    #[test]
    fn versioned_header_round_trips_algorithm_details_and_lengths() {
        let encoded = encode_versioned_header(DETAILS, &[7; 32], &[9; 12], 16, 4096);

        let Ok(FileHeader::Versioned(decoded)) = read_header(&mut Cursor::new(&encoded)) else {
            panic!("expected a versioned header");
        };
        assert_eq!(decoded.chunk_size, Some(4096));
        assert_eq!(decoded.details, DETAILS);
        assert_eq!(decoded.key_material, [7; 32]);
        assert_eq!(decoded.nonce, [9; 12]);
        assert_eq!(decoded.tag_size, 16);
        assert_eq!(decoded.authenticated_bytes, encoded);
    }

    #[test]
    fn wrong_magic_returns_a_format_error() {
        let mut bytes = preamble(CURRENT_VERSION);
        bytes[4] ^= 0xff;
        let error = read_header(&mut Cursor::new(bytes)).err().unwrap();
        assert!(matches!(error, AppError::InvalidFormat(message) if message.contains("magic")));
    }

    #[test]
    fn unsupported_version_returns_a_format_error() {
        let error = read_header(&mut Cursor::new(preamble(99))).err().unwrap();
        assert!(
            matches!(error, AppError::InvalidFormat(message) if message.contains("version 99"))
        );
    }

    #[test]
    fn oversized_lengths_are_rejected_before_allocation() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(&DETAILS.key_establishment.to_be_bytes());
        encoded.extend_from_slice(&DETAILS.data_cipher.to_be_bytes());
        encoded.extend_from_slice(&u32::MAX.to_be_bytes());
        encoded.extend_from_slice(&12_u16.to_be_bytes());
        encoded.extend_from_slice(&16_u16.to_be_bytes());
        let error = read_versioned_header(&mut Cursor::new(encoded), CURRENT_VERSION)
            .err()
            .unwrap();
        assert!(
            matches!(error, AppError::InvalidFormat(message) if message.contains("key-material"))
        );
    }

    #[test]
    fn version_one_headers_have_no_chunk_size() {
        let mut encoded = encode_versioned_header(DETAILS, &[7; 32], &[9; 12], 16, 4096);
        encoded.truncate(encoded.len() - 4);
        encoded[MAGIC_PREFIX.len()..PREAMBLE_SIZE].copy_from_slice(&VERSION_1.to_be_bytes());

        let Ok(FileHeader::Versioned(decoded)) = read_header(&mut Cursor::new(&encoded)) else {
            panic!("expected a versioned header");
        };
        assert_eq!(decoded.chunk_size, None);
        assert_eq!(decoded.authenticated_bytes, encoded);
    }

    #[test]
    fn invalid_chunk_sizes_are_rejected() {
        for chunk_size in [0, MAX_CHUNK_SIZE + 1] {
            let encoded = encode_versioned_header(DETAILS, &[7; 32], &[9; 12], 16, chunk_size);
            let error = read_header(&mut Cursor::new(encoded)).err().unwrap();
            assert!(
                matches!(error, AppError::InvalidFormat(message) if message.contains("chunk size"))
            );
        }
    }
}
