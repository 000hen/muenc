use std::io::Read;

use crate::{
    crypto::AlgorithmDetails,
    error::{AppError, Result},
};

pub const MAGIC_PREFIX: &[u8; 11] = b"\0\0\0\0MUENC\0\0";
pub const PREAMBLE_SIZE: usize = 13;
pub const LEGACY_NONCE_SIZE: usize = 16;

const LEGACY_VERSION: u16 = 0;
const VERSION_1: u16 = 1;
const CURRENT_VERSION: u16 = 2;
const VERSIONED_METADATA_SIZE: usize = 12;
const CHUNK_SIZE_FIELD_SIZE: usize = 4;
const MAX_KEY_MATERIAL_SIZE: usize = 16 * 1024 * 1024;
const MAX_NONCE_SIZE: usize = 64;
const MAX_TAG_SIZE: usize = 64;
const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// Parsed framing before any method-specific private-key operation.
pub enum FileHeader {
    Legacy,
    /// One AEAD stream whose tag ends the file.
    Version1(VersionedHeader),
    /// Independently authenticated chunks of `chunk_size` plaintext bytes.
    Version2 {
        header: VersionedHeader,
        chunk_size: usize,
    },
}

pub struct VersionedHeader {
    pub details: AlgorithmDetails,
    pub key_material: Vec<u8>,
    pub nonce: Vec<u8>,
    pub tag_size: usize,
    /// The exact header encoding, authenticated as AAD.
    pub authenticated_bytes: Vec<u8>,
}

impl VersionedHeader {
    pub fn require_sizes(&self, nonce_size: usize, tag_size: usize) -> Result<()> {
        if self.nonce.len() != nonce_size || self.tag_size != tag_size {
            return Err(AppError::InvalidFormat(format!(
                "method requires a {nonce_size}-byte nonce and {tag_size}-byte authentication tag"
            )));
        }
        Ok(())
    }
}

/// Encodes a current-version header: the version-1 layout followed by the chunk size.
pub fn encode_chunked_header(
    details: AlgorithmDetails,
    key_material: &[u8],
    nonce: &[u8],
    tag_size: usize,
    chunk_size: usize,
) -> Vec<u8> {
    [
        &MAGIC_PREFIX[..],
        &CURRENT_VERSION.to_be_bytes(),
        &details.key_establishment.to_be_bytes(),
        &details.data_cipher.to_be_bytes(),
        &(key_material.len() as u32).to_be_bytes(),
        &(nonce.len() as u16).to_be_bytes(),
        &(tag_size as u16).to_be_bytes(),
        key_material,
        nonce,
        &(chunk_size as u32).to_be_bytes(),
    ]
    .concat()
}

pub fn read_header(reader: &mut dyn Read) -> Result<FileHeader> {
    let mut bytes = read_field(reader, PREAMBLE_SIZE, "format preamble")?;
    if bytes[..MAGIC_PREFIX.len()] != MAGIC_PREFIX[..] {
        return Err(AppError::InvalidFormat(
            "magic number does not match this program".into(),
        ));
    }
    let version = be(&bytes[MAGIC_PREFIX.len()..]) as u16;
    match version {
        LEGACY_VERSION => return Ok(FileHeader::Legacy),
        VERSION_1 | CURRENT_VERSION => {}
        _ => {
            return Err(AppError::InvalidFormat(format!(
                "unsupported format version {version}"
            )));
        }
    }
    bytes.extend(read_field(
        reader,
        VERSIONED_METADATA_SIZE,
        "versioned header",
    )?);
    let field = |start: usize, end: usize| be(&bytes[PREAMBLE_SIZE + start..PREAMBLE_SIZE + end]);
    let details = AlgorithmDetails {
        key_establishment: field(0, 2) as u16,
        data_cipher: field(2, 4) as u16,
    };
    let key_material_size = bounded(field(4, 8), MAX_KEY_MATERIAL_SIZE, "key-material length")?;
    let nonce_size = bounded(field(8, 10), MAX_NONCE_SIZE, "nonce length")?;
    let tag_size = bounded(field(10, 12), MAX_TAG_SIZE, "authentication-tag length")?;
    let key_material = read_field(reader, key_material_size, "key-establishment material")?;
    let nonce = read_field(reader, nonce_size, "encryption nonce")?;
    bytes.extend(&key_material);
    bytes.extend(&nonce);
    let mut header = VersionedHeader {
        details,
        key_material,
        nonce,
        tag_size,
        authenticated_bytes: bytes,
    };
    if version == VERSION_1 {
        return Ok(FileHeader::Version1(header));
    }
    let chunk_size_field = read_field(reader, CHUNK_SIZE_FIELD_SIZE, "chunk size")?;
    let chunk_size = be(&chunk_size_field);
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(AppError::InvalidFormat(format!(
            "invalid chunk size {chunk_size}"
        )));
    }
    header.authenticated_bytes.extend(&chunk_size_field);
    Ok(FileHeader::Version2 { header, chunk_size })
}

/// Reads exactly `length` bytes, growing the buffer only as data arrives, so a forged length
/// cannot allocate ahead of the input.
pub fn read_field(reader: &mut dyn Read, length: usize, what: &str) -> Result<Vec<u8>> {
    let mut field = Vec::new();
    reader
        .take(length as u64)
        .read_to_end(&mut field)
        .map_err(|error| AppError::io("read the encrypted file", "<input>", error))?;
    if field.len() < length {
        return Err(AppError::InvalidFormat(format!(
            "missing or incomplete {what}"
        )));
    }
    Ok(field)
}

fn be(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |value, byte| value << 8 | usize::from(*byte))
}

fn bounded(length: usize, max: usize, what: &str) -> Result<usize> {
    if length == 0 || length > max {
        return Err(AppError::InvalidFormat(format!("invalid {what} {length}")));
    }
    Ok(length)
}
