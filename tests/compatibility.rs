//! File-format compatibility and end-to-end behavior.

use std::{
    env, fs,
    io::Cursor,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use clap::ValueEnum;
use zeroize::Zeroizing;

use crate::{
    application::{
        PRIVATE_KEY_FILE, PUBLIC_KEY_FILE, decrypt, encrypt, generate_keypair, keypair_exists,
    },
    crypto::{AlgorithmDetails, CHUNK_SIZE, CipherAlgorithm, KeyAlgorithm, Secret, TAG_SIZE},
    error::{AppError, Result},
    file_format::{FileHeader, encode_chunked_header, read_header},
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const PASSPHRASE: &[u8] = b"pw";
const KEYS: [KeyAlgorithm; 3] = [
    KeyAlgorithm::Rsa,
    KeyAlgorithm::X25519,
    KeyAlgorithm::X25519MlKem768,
];
const CIPHERS: [CipherAlgorithm; 2] = [
    CipherAlgorithm::Aes256Gcm,
    CipherAlgorithm::ChaCha20Poly1305,
];

pub struct TestDirectory(pub PathBuf);

impl TestDirectory {
    pub fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "muenc-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// ML-KEM-768 needs OpenSSL 3.5 at run time; older system libraries skip hybrid cases.
pub fn supported(algorithm: KeyAlgorithm) -> bool {
    algorithm != KeyAlgorithm::X25519MlKem768 || openssl::version::number() >= 0x3050_0000
}

fn keys(algorithms: &[KeyAlgorithm]) -> impl Iterator<Item = KeyAlgorithm> + '_ {
    algorithms
        .iter()
        .copied()
        .filter(|algorithm| supported(*algorithm))
}

fn passphrase() -> Result<Secret> {
    Ok(Zeroizing::new(PASSPHRASE.to_vec()))
}

fn no_prompt() -> Result<Secret> {
    panic!("unencrypted keys must not prompt")
}

fn decrypt_with(encrypted: &Path, output: &Path, key: &Path) -> Result<()> {
    let pem = fs::read(key).unwrap();
    match crate::crypto::is_encrypted_pem(&pem) {
        true => decrypt(encrypted, output, key, passphrase),
        false => decrypt(encrypted, output, key, no_prompt),
    }
}

fn details(algorithm: KeyAlgorithm, cipher: CipherAlgorithm) -> AlgorithmDetails {
    AlgorithmDetails {
        key_establishment: algorithm.key_establishment().id(),
        data_cipher: cipher.data_cipher().id(),
    }
}

/// Every fixture: `(file, private key, expected plaintext)`.
fn fixtures() -> Vec<(PathBuf, PathBuf, Vec<u8>)> {
    let root = Path::new(FIXTURES);
    let mut fixtures = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let file = entry.unwrap().path();
        let name = file.file_name().unwrap().to_str().unwrap().to_owned();
        if !name.ends_with(".enc") {
            continue;
        }
        let algorithm = KEYS
            .into_iter()
            .rev()
            .find(|algorithm| {
                name.contains(&format!(
                    ".{}",
                    algorithm.to_possible_value().unwrap().get_name()
                ))
            })
            .unwrap();
        if !supported(algorithm) {
            continue;
        }
        let directory = if name.starts_with("pw.") {
            "keys-pw"
        } else {
            "keys"
        };
        let plaintext = if name.starts_with("empty.") {
            "empty.bin"
        } else {
            "plain.bin"
        };
        let key = root
            .join(directory)
            .join(algorithm.to_possible_value().unwrap().get_name())
            .join(PRIVATE_KEY_FILE);
        fixtures.push((file, key, fs::read(root.join(plaintext)).unwrap()));
    }
    assert!(fixtures.len() >= 17, "fixtures are missing");
    fixtures
}

#[test]
fn every_fixture_from_earlier_releases_decrypts() {
    let directory = TestDirectory::new();
    let output = directory.path("output");
    for (file, key, plaintext) in fixtures() {
        decrypt_with(&file, &output, &key).unwrap_or_else(|error| panic!("{file:?}: {error}"));
        assert_eq!(fs::read(&output).unwrap(), plaintext, "{file:?}");
    }
}

/// Exhaustive single-byte damage: every bit-flipped byte, every truncation, and an extension.
#[test]
fn every_damaged_fixture_is_rejected_without_output() {
    let directory = TestDirectory::new();
    let damaged = directory.path("damaged.enc");
    let output = directory.path("output");
    fs::write(&output, b"known good").unwrap();
    for (file, key, _) in fixtures() {
        let original = fs::read(&file).unwrap();
        let mut cases = Vec::new();
        for index in 0..original.len() {
            let mut flipped = original.clone();
            flipped[index] ^= 1 << (index % 8);
            cases.push((format!("byte {index} flipped"), flipped));
            cases.push((format!("truncated to {index}"), original[..index].to_vec()));
        }
        cases.push(("extended".into(), [&original[..], &[0]].concat()));
        for (case, bytes) in cases {
            fs::write(&damaged, bytes).unwrap();
            assert!(
                decrypt_with(&damaged, &output, &key).is_err(),
                "{file:?} {case} was accepted"
            );
            assert_eq!(fs::read(&output).unwrap(), b"known good", "{file:?} {case}");
        }
    }
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
}

#[test]
fn chunked_files_reject_reordered_removed_and_duplicated_chunks() {
    let directory = TestDirectory::new();
    let damaged = directory.path("damaged.enc");
    let output = directory.path("output");
    let root = Path::new(FIXTURES);
    for name in [
        "chunked.rsa.aes-256-gcm.enc",
        "chunked.x25519.chacha20-poly1305.enc",
    ] {
        let encoded = fs::read(root.join(name)).unwrap();
        let algorithm = if name.contains("rsa") {
            "rsa"
        } else {
            "x25519"
        };
        let key = root.join("keys").join(algorithm).join(PRIVATE_KEY_FILE);
        // 300 bytes in 64-byte chunks: four full chunks and a 44-byte final chunk.
        let body = encoded.len() - (4 * 80 + 60);
        let mut chunks: Vec<_> = encoded[body..].chunks(80).map(<[u8]>::to_vec).collect();
        let join = |chunks: &[Vec<u8>]| [&encoded[..body], &chunks.concat()].concat();
        let mut cases = vec![join(&[&chunks[..1], &chunks[2..]].concat())];
        cases.push(join(&[&chunks[..], &chunks[4..]].concat()));
        cases.push(join(&chunks[..4]));
        chunks.swap(0, 1);
        cases.push(join(&chunks));
        for bytes in cases {
            fs::write(&damaged, bytes).unwrap();
            assert!(decrypt_with(&damaged, &output, &key).is_err(), "{name}");
            assert!(!output.exists());
        }
    }
}

#[test]
fn every_key_and_cipher_round_trips_at_chunk_boundaries() {
    let directory = TestDirectory::new();
    let (input, encrypted, output) = (
        directory.path("input"),
        directory.path("input.enc"),
        directory.path("output"),
    );
    for algorithm in keys(&KEYS) {
        let keys = directory.path(&format!("{algorithm:?}"));
        generate_keypair(&keys, None, algorithm).unwrap();
        for cipher in CIPHERS.into_iter().map(Some).chain([None]) {
            for size in [
                0,
                1,
                CHUNK_SIZE - 1,
                CHUNK_SIZE,
                CHUNK_SIZE + 1,
                2 * CHUNK_SIZE + 77,
            ] {
                let plaintext: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
                fs::write(&input, &plaintext).unwrap();
                fs::write(&output, b"stale").unwrap();
                encrypt(&input, &encrypted, &keys.join(PUBLIC_KEY_FILE), cipher).unwrap();
                let encoded = fs::read(&encrypted).unwrap();
                let Ok(FileHeader::Version2 { header, .. }) =
                    read_header(&mut Cursor::new(&encoded))
                else {
                    panic!("expected a version-2 header");
                };
                let scheme = algorithm.key_establishment();
                let data_cipher =
                    cipher.map_or(scheme.default_cipher(), |cipher| cipher.data_cipher());
                assert_eq!(
                    header.details,
                    AlgorithmDetails {
                        key_establishment: scheme.id(),
                        data_cipher: data_cipher.id(),
                    }
                );
                assert_eq!(
                    encoded.len(),
                    header.authenticated_bytes.len() + size + (size / CHUNK_SIZE + 1) * TAG_SIZE
                );
                decrypt(&encrypted, &output, &keys.join(PRIVATE_KEY_FILE), no_prompt).unwrap();
                assert_eq!(
                    fs::read(&output).unwrap(),
                    plaintext,
                    "{algorithm:?} {cipher:?} {size}"
                );
            }
        }
    }
}

#[test]
fn swapped_or_unknown_cipher_ids_are_rejected() {
    let directory = TestDirectory::new();
    let (input, encrypted, output) = (
        directory.path("input"),
        directory.path("input.enc"),
        directory.path("output"),
    );
    fs::write(&input, b"plaintext bound to its cipher").unwrap();
    for algorithm in keys(&KEYS) {
        let keys = directory.path(&format!("{algorithm:?}"));
        generate_keypair(&keys, Some(PASSPHRASE), algorithm).unwrap();
        let private = keys.join(PRIVATE_KEY_FILE);
        for cipher in CIPHERS {
            encrypt(
                &input,
                &encrypted,
                &keys.join(PUBLIC_KEY_FILE),
                Some(cipher),
            )
            .unwrap();
            let original = fs::read(&encrypted).unwrap();
            // The other cipher shares the data key, so only the header AAD rejects the swap.
            let mut swapped = original.clone();
            swapped[16] = 3 - cipher.data_cipher().id() as u8;
            fs::write(&encrypted, swapped).unwrap();
            let error = decrypt(&encrypted, &output, &private, passphrase).unwrap_err();
            assert!(matches!(error, AppError::AuthenticationFailed), "{error}");
            // Unknown ciphers are rejected before the passphrase prompt.
            let mut unknown = original;
            unknown[16] = 0x7f;
            fs::write(&encrypted, unknown).unwrap();
            let error = decrypt(&encrypted, &output, &private, no_prompt).unwrap_err();
            assert!(matches!(
                error,
                AppError::UnsupportedAlgorithms {
                    data_cipher: 0x7f,
                    ..
                }
            ));
            assert!(!output.exists());
        }
    }
}

#[test]
fn shortened_authentication_tags_are_rejected() {
    let directory = TestDirectory::new();
    let (input, encrypted, output) = (
        directory.path("input"),
        directory.path("input.enc"),
        directory.path("output"),
    );
    fs::write(&input, b"message").unwrap();
    generate_keypair(&directory.0, None, KeyAlgorithm::X25519).unwrap();
    encrypt(&input, &encrypted, &directory.path(PUBLIC_KEY_FILE), None).unwrap();
    let mut encoded = fs::read(&encrypted).unwrap();
    encoded[23..25].copy_from_slice(&8_u16.to_be_bytes());
    fs::write(&encrypted, encoded).unwrap();
    let error = decrypt(
        &encrypted,
        &output,
        &directory.path(PRIVATE_KEY_FILE),
        no_prompt,
    );
    assert!(matches!(error, Err(AppError::InvalidFormat(message)) if message.contains("16-byte")));
}

#[test]
fn private_keys_are_not_interchangeable_across_schemes() {
    let directory = TestDirectory::new();
    let input = directory.path("input");
    let output = directory.path("output");
    fs::write(&input, b"cross-key message").unwrap();
    let encrypted: Vec<_> = keys(&KEYS)
        .map(|algorithm| {
            let keys = directory.path(&format!("{algorithm:?}"));
            let file = directory.path(&format!("{algorithm:?}.enc"));
            generate_keypair(&keys, None, algorithm).unwrap();
            encrypt(&input, &file, &keys.join(PUBLIC_KEY_FILE), None).unwrap();
            (algorithm, file, keys.join(PRIVATE_KEY_FILE))
        })
        .collect();
    for (file_algorithm, file, _) in &encrypted {
        for (key_algorithm, _, key) in &encrypted {
            if file_algorithm != key_algorithm {
                let error = decrypt(file, &output, key, no_prompt).unwrap_err();
                assert!(
                    matches!(error, AppError::KeyAlgorithmMismatch { .. }),
                    "{error}"
                );
                assert!(!output.exists());
            }
        }
    }
}

#[test]
fn encrypted_private_keys_prompt_once_and_reject_wrong_passphrases() {
    let directory = TestDirectory::new();
    let (input, encrypted, output) = (
        directory.path("input"),
        directory.path("input.enc"),
        directory.path("output"),
    );
    fs::write(&input, b"secret message").unwrap();
    for algorithm in keys(&KEYS) {
        let keys = directory.path(&format!("{algorithm:?}"));
        generate_keypair(&keys, Some(b"correct horse"), algorithm).unwrap();
        let private = keys.join(PRIVATE_KEY_FILE);
        assert!(crate::crypto::is_encrypted_pem(
            &fs::read(&private).unwrap()
        ));
        encrypt(&input, &encrypted, &keys.join(PUBLIC_KEY_FILE), None).unwrap();
        let wrong = decrypt(&encrypted, &output, &private, || {
            Ok(Zeroizing::new(b"wrong".to_vec()))
        });
        assert!(matches!(wrong, Err(AppError::InvalidPassphrase)));
        let mut prompts = 0;
        decrypt(&encrypted, &output, &private, || {
            prompts += 1;
            Ok(Zeroizing::new(b"correct horse".to_vec()))
        })
        .unwrap();
        assert_eq!(
            (prompts, fs::read(&output).unwrap()),
            (1, b"secret message".to_vec())
        );
    }
}

#[test]
fn malformed_headers_never_panic_or_allocate_ahead_of_data() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let valid = encode_chunked_header(
        details(KeyAlgorithm::X25519, CipherAlgorithm::Aes256Gcm),
        &[7; 32],
        &[9; 12],
        TAG_SIZE,
        CHUNK_SIZE,
    );
    for _ in 0..200_000 {
        let mut bytes = valid.clone();
        for _ in 0..1 + random() % 4 {
            let index = random() as usize % bytes.len();
            bytes[index] = random() as u8;
        }
        bytes.truncate(random() as usize % (bytes.len() + 1));
        let _ = read_header(&mut Cursor::new(&bytes));
    }
    let mut claims_16_mib = valid[..25].to_vec();
    claims_16_mib[17..21].copy_from_slice(&(16_u32 << 20).to_be_bytes());
    let error = read_header(&mut Cursor::new(claims_16_mib)).err().unwrap();
    assert!(
        matches!(error, AppError::InvalidFormat(message) if message.contains("key-establishment material"))
    );
    for (offset, value, message) in [
        (4, 0xff, "magic"),
        (12, 9, "version 9"),
        (24, 65, "authentication-tag length"),
    ] {
        let mut bytes = valid.clone();
        bytes[offset] = value;
        let error = read_header(&mut Cursor::new(bytes)).err().unwrap();
        assert!(
            matches!(error, AppError::InvalidFormat(text) if text.contains(message)),
            "{message}"
        );
    }
    for size in [0_u32, (4 << 20) + 1] {
        let mut bytes = valid.clone();
        let end = bytes.len();
        bytes[end - 4..].copy_from_slice(&size.to_be_bytes());
        let error = read_header(&mut Cursor::new(bytes)).err().unwrap();
        assert!(matches!(error, AppError::InvalidFormat(text) if text.contains("chunk size")));
    }
}

#[test]
fn failed_private_key_publication_restores_the_previous_public_key() {
    let directory = TestDirectory::new();
    fs::write(directory.path(PUBLIC_KEY_FILE), b"previous public key").unwrap();
    fs::create_dir(directory.path(PRIVATE_KEY_FILE)).unwrap();
    let error = generate_keypair(&directory.0, None, KeyAlgorithm::X25519).unwrap_err();
    assert!(matches!(error, AppError::Io { .. }));
    assert_eq!(
        fs::read(directory.path(PUBLIC_KEY_FILE)).unwrap(),
        b"previous public key"
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
}

#[test]
fn failed_initial_key_publication_removes_the_new_public_key() {
    let directory = TestDirectory::new();
    fs::create_dir(directory.path(PRIVATE_KEY_FILE)).unwrap();
    assert!(generate_keypair(&directory.0, None, KeyAlgorithm::X25519).is_err());
    assert!(!directory.path(PUBLIC_KEY_FILE).exists());
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[test]
fn existing_keys_require_explicit_overwrite_authorization() {
    let directory = TestDirectory::new();
    assert!(!keypair_exists(&directory.0, false).unwrap());
    fs::write(directory.path(PRIVATE_KEY_FILE), b"existing").unwrap();
    assert!(matches!(
        keypair_exists(&directory.0, false),
        Err(AppError::KeypairAlreadyExists(_))
    ));
    assert!(keypair_exists(&directory.0, true).unwrap());
}
