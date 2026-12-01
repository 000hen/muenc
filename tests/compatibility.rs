use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use clap::ValueEnum;
use muenc::{
    AppError, application,
    crypto::{CipherAlgorithm, KeyAlgorithm, method_for_header, prepare_encryption},
    file_format::{
        CURRENT_VERSION, LEGACY_MAGIC, LEGACY_NONCE_SIZE, LEGACY_TAG_SIZE, MAGIC_PREFIX,
        PREAMBLE_SIZE, VERSION_1, preamble, read_header,
    },
};
use openssl::{
    encrypt::Encrypter,
    pkey::PKey,
    rsa::Padding,
    symm::{Cipher, Crypter, Mode},
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn failed_private_key_publication_restores_the_previous_public_key() {
    let directory = TestDirectory::new();
    let public = directory.path("public_key.pem");
    fs::write(&public, b"previous public key").unwrap();
    fs::create_dir(directory.path("private_key.pem")).unwrap();

    let error =
        application::generate_keypair(&directory.0, None, KeyAlgorithm::X25519).unwrap_err();
    assert!(matches!(error, AppError::Io { .. }));
    assert_eq!(fs::read(public).unwrap(), b"previous public key");
    assert!(directory.path("private_key.pem").is_dir());
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
}

#[test]
fn failed_initial_key_publication_removes_the_new_public_key() {
    let directory = TestDirectory::new();
    fs::create_dir(directory.path("private_key.pem")).unwrap();
    assert!(application::generate_keypair(&directory.0, None, KeyAlgorithm::X25519).is_err());
    assert!(!directory.path("public_key.pem").exists());
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
}

#[cfg(windows)]
#[test]
fn locked_private_key_preserves_the_existing_keypair() {
    use std::os::windows::fs::OpenOptionsExt;

    let directory = TestDirectory::new();
    application::generate_keypair(&directory.0, None, KeyAlgorithm::X25519).unwrap();
    let public = fs::read(directory.path("public_key.pem")).unwrap();
    let private = fs::read(directory.path("private_key.pem")).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(directory.path("private_key.pem"))
        .unwrap();
    assert!(application::generate_keypair(&directory.0, None, KeyAlgorithm::X25519).is_err());
    assert_eq!(fs::read(directory.path("public_key.pem")).unwrap(), public);
    assert_eq!(
        fs::read(directory.path("private_key.pem")).unwrap(),
        private
    );
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    drop(lock);
}

const KEY_ALGORITHM_IDS: [(KeyAlgorithm, u8); 3] = [
    (KeyAlgorithm::Rsa, 1),
    (KeyAlgorithm::X25519, 2),
    (KeyAlgorithm::X25519MlKem768, 3),
];
const CIPHER_IDS: [(CipherAlgorithm, u8); 2] = [
    (CipherAlgorithm::Aes256Gcm, 1),
    (CipherAlgorithm::ChaCha20Poly1305, 2),
];

fn header_ids(encoded: &[u8]) -> [u8; 4] {
    encoded[PREAMBLE_SIZE..PREAMBLE_SIZE + 4]
        .try_into()
        .unwrap()
}

#[test]
fn every_key_and_cipher_combination_round_trips() {
    assert_eq!(
        KeyAlgorithm::value_variants().len(),
        KEY_ALGORITHM_IDS.len()
    );
    assert_eq!(CipherAlgorithm::value_variants().len(), CIPHER_IDS.len());
    for (key_algorithm, key_id) in KEY_ALGORITHM_IDS {
        let directory = TestDirectory::new();
        let keys = directory.path("keys");
        application::generate_keypair(&keys, None, key_algorithm).unwrap();
        for (cipher, cipher_id) in CIPHER_IDS {
            for plaintext in [&b""[..], b"a message for every key and cipher pairing"] {
                let input = directory.path("input.bin");
                let encrypted = directory.path("input.bin.enc");
                let decrypted = directory.path("output.bin");
                fs::write(&input, plaintext).unwrap();
                fs::write(&decrypted, b"stale output").unwrap();

                application::encrypt(
                    &input,
                    &encrypted,
                    &keys.join("public_key.pem"),
                    Some(cipher),
                )
                .unwrap();
                assert_eq!(
                    header_ids(&fs::read(&encrypted).unwrap()),
                    [0, key_id, 0, cipher_id],
                    "{key_algorithm} with {cipher:?}"
                );
                application::decrypt(
                    &encrypted,
                    &decrypted,
                    &keys.join("private_key.pem"),
                    || unreachable!(),
                )
                .unwrap();
                assert_eq!(
                    fs::read(&decrypted).unwrap(),
                    plaintext,
                    "{key_algorithm} with {cipher:?}"
                );
            }
        }
    }
}

#[test]
fn omitted_cipher_preserves_the_original_pairing_for_each_key_type() {
    for (key_algorithm, expected_ids) in [
        (KeyAlgorithm::Rsa, [0, 1, 0, 1]),
        (KeyAlgorithm::X25519, [0, 2, 0, 2]),
        (KeyAlgorithm::X25519MlKem768, [0, 3, 0, 2]),
    ] {
        let keys = key_algorithm
            .key_establishment()
            .generate_keypair(None)
            .unwrap();
        let session = prepare_encryption(&keys.public_key_pem, None).unwrap();
        assert_eq!(header_ids(&session.header), expected_ids, "{key_algorithm}");
    }
}

#[test]
fn modified_data_cipher_id_fails_authentication_without_output() {
    const PASSPHRASE: &[u8] = b"cipher swap passphrase";
    let cipher_id = PREAMBLE_SIZE + 3;
    for (key_algorithm, _) in KEY_ALGORITHM_IDS {
        let directory = TestDirectory::new();
        let keys = directory.path("keys");
        let input = directory.path("input.txt");
        let encrypted = directory.path("input.enc");
        let output = directory.path("output.txt");
        fs::write(&input, b"plaintext bound to its cipher").unwrap();
        application::generate_keypair(&keys, Some(PASSPHRASE), key_algorithm).unwrap();

        for (cipher, original_id) in CIPHER_IDS {
            application::encrypt(
                &input,
                &encrypted,
                &keys.join("public_key.pem"),
                Some(cipher),
            )
            .unwrap();
            let original = fs::read(&encrypted).unwrap();
            assert_eq!(original[cipher_id], original_id);

            // The other valid cipher decrypts with the same data key, so only the header AAD
            // and tag reject the substitution.
            let mut swapped = original.clone();
            swapped[cipher_id] = 3 - original_id;
            fs::write(&encrypted, swapped).unwrap();
            let error =
                application::decrypt(&encrypted, &output, &keys.join("private_key.pem"), || {
                    Ok(PASSPHRASE.to_vec())
                })
                .unwrap_err();
            assert!(
                matches!(error, AppError::AuthenticationFailed),
                "{key_algorithm} with {cipher:?}: {error}"
            );
            assert!(!output.exists());

            // Unknown ciphers are rejected before the passphrase prompt.
            let mut unknown = original;
            unknown[cipher_id] = 0x7f;
            fs::write(&encrypted, unknown).unwrap();
            let error = application::decrypt(
                &encrypted,
                &output,
                &keys.join("private_key.pem"),
                || unreachable!(),
            )
            .unwrap_err();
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
fn modern_methods_reject_shortened_authentication_tags() {
    for (key_algorithm, _) in KEY_ALGORITHM_IDS {
        let keys = key_algorithm
            .key_establishment()
            .generate_keypair(None)
            .unwrap();
        for (cipher, _) in CIPHER_IDS {
            let session = prepare_encryption(&keys.public_key_pem, Some(cipher)).unwrap();
            let mut header = session.header;
            // The generic format accepts this length; each method must reject it.
            header[PREAMBLE_SIZE + 10..PREAMBLE_SIZE + 12].copy_from_slice(&8_u16.to_be_bytes());
            let mut reader = std::io::Cursor::new(header);
            let header = read_header(&mut reader).unwrap();
            let error = method_for_header(&header)
                .unwrap()
                .prepare_decryption(&mut reader, header, &keys.private_key_pem, None)
                .err()
                .expect("the method must require its full authentication tag");
            assert!(
                matches!(error, AppError::InvalidFormat(_)),
                "{key_algorithm} with {cipher:?}"
            );
        }
    }
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "muenc-tests-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn rsa_round_trip_uses_the_current_version_and_supports_in_place_operation() {
    let directory = TestDirectory::new();
    let keys = directory.path("keys");
    let input = directory.path("input.bin");
    let encrypted = directory.path("input.bin.enc");
    let decrypted = directory.path("decrypted.bin");
    let plaintext: Vec<u8> = (0..2 * 1024 * 1024 + 137)
        .map(|index| (index % 251) as u8)
        .collect();
    fs::write(&input, &plaintext).unwrap();

    application::generate_keypair(&keys, None, KeyAlgorithm::Rsa).unwrap();
    application::encrypt(&input, &encrypted, &keys.join("public_key.pem"), None).unwrap();
    application::decrypt(
        &encrypted,
        &decrypted,
        &keys.join("private_key.pem"),
        || panic!("an unencrypted private key must not request a passphrase"),
    )
    .unwrap();

    assert_eq!(fs::read(decrypted).unwrap(), plaintext);
    let encoded = fs::read(encrypted).unwrap();
    assert_eq!(&encoded[..MAGIC_PREFIX.len()], MAGIC_PREFIX);
    assert_eq!(
        &encoded[MAGIC_PREFIX.len()..PREAMBLE_SIZE],
        &CURRENT_VERSION.to_be_bytes()
    );
    assert_eq!(&encoded[PREAMBLE_SIZE..PREAMBLE_SIZE + 2], &[0, 1]);
    assert_eq!(&encoded[PREAMBLE_SIZE + 2..PREAMBLE_SIZE + 4], &[0, 1]);

    application::encrypt(&input, &input, &keys.join("public_key.pem"), None).unwrap();
    application::decrypt(
        &input,
        &input,
        &keys.join("private_key.pem"),
        || unreachable!(),
    )
    .unwrap();
    assert_eq!(fs::read(input).unwrap(), plaintext);
}

#[test]
fn x25519_chacha20_poly1305_round_trip_and_auto_detection() {
    let directory = TestDirectory::new();
    let keys = directory.path("keys");
    let input = directory.path("message.txt");
    let encrypted = directory.path("message.enc");
    let decrypted = directory.path("message.out");
    fs::write(&input, b"a message for the modern algorithm").unwrap();

    application::generate_keypair(&keys, Some(b"modern passphrase"), KeyAlgorithm::X25519).unwrap();
    application::encrypt(&input, &encrypted, &keys.join("public_key.pem"), None).unwrap();
    application::decrypt(
        &encrypted,
        &decrypted,
        &keys.join("private_key.pem"),
        || Ok(b"modern passphrase".to_vec()),
    )
    .unwrap();

    assert_eq!(
        fs::read(decrypted).unwrap(),
        b"a message for the modern algorithm"
    );
    let encoded = fs::read(encrypted).unwrap();
    assert_eq!(&encoded[PREAMBLE_SIZE..PREAMBLE_SIZE + 2], &[0, 2]);
    assert_eq!(&encoded[PREAMBLE_SIZE + 2..PREAMBLE_SIZE + 4], &[0, 2]);
}

#[test]
fn x25519_mlkem768_round_trip_dispatch_and_header_authentication() {
    const KEY_MATERIAL_SIZE: usize = 1088 + 32;
    let directory = TestDirectory::new();
    let keys = directory.path("keys");
    let input = directory.path("message.txt");
    let encrypted = directory.path("message.enc");
    let output = directory.path("message.out");
    fs::write(&input, b"a message for the hybrid algorithm").unwrap();

    application::generate_keypair(
        &keys,
        Some(b"hybrid passphrase"),
        KeyAlgorithm::X25519MlKem768,
    )
    .unwrap();
    application::encrypt(&input, &encrypted, &keys.join("public_key.pem"), None).unwrap();
    application::decrypt(&encrypted, &output, &keys.join("private_key.pem"), || {
        Ok(b"hybrid passphrase".to_vec())
    })
    .unwrap();
    assert_eq!(
        fs::read(&output).unwrap(),
        b"a message for the hybrid algorithm"
    );

    let original = fs::read(&encrypted).unwrap();
    assert_eq!(&original[PREAMBLE_SIZE..PREAMBLE_SIZE + 2], &[0, 3]);
    assert_eq!(&original[PREAMBLE_SIZE + 2..PREAMBLE_SIZE + 4], &[0, 2]);
    assert_eq!(
        &original[PREAMBLE_SIZE + 4..PREAMBLE_SIZE + 8],
        &(KEY_MATERIAL_SIZE as u32).to_be_bytes()
    );

    // ML-KEM ciphertext, ephemeral X25519 key, and nonce are all bound to the data key or AAD.
    let key_material = PREAMBLE_SIZE + 12;
    for index in [
        key_material,
        key_material + 1087,
        key_material + 1088,
        key_material + KEY_MATERIAL_SIZE,
    ] {
        let mut damaged = original.clone();
        damaged[index] ^= 0x40;
        fs::write(&encrypted, damaged).unwrap();
        let error =
            application::decrypt(&encrypted, &output, &keys.join("private_key.pem"), || {
                Ok(b"hybrid passphrase".to_vec())
            })
            .unwrap_err();
        assert!(matches!(error, AppError::AuthenticationFailed), "{index}");
        assert_eq!(
            fs::read(&output).unwrap(),
            b"a message for the hybrid algorithm"
        );
    }
}

#[test]
fn private_keys_are_not_interchangeable_across_methods() {
    let directory = TestDirectory::new();
    let input = directory.path("message.txt");
    fs::write(&input, b"cross-key message").unwrap();
    let mut encrypted = Vec::new();
    for (name, algorithm) in [
        ("hybrid", KeyAlgorithm::X25519MlKem768),
        ("x25519", KeyAlgorithm::X25519),
        ("rsa", KeyAlgorithm::Rsa),
    ] {
        let keys = directory.path(name);
        let output = directory.path(&format!("{name}.enc"));
        application::generate_keypair(&keys, None, algorithm).unwrap();
        application::encrypt(&input, &output, &keys.join("public_key.pem"), None).unwrap();
        encrypted.push((name, output, keys.join("private_key.pem")));
    }

    let output = directory.path("message.out");
    for (file_name, file, _) in &encrypted {
        for (key_name, _, key) in &encrypted {
            if file_name == key_name {
                continue;
            }
            let error = application::decrypt(file, &output, key, || unreachable!()).unwrap_err();
            assert!(
                matches!(error, AppError::KeyAlgorithmMismatch { .. }),
                "{key_name} key on {file_name} file: {error}"
            );
            assert!(!output.exists());
        }
    }
}

#[test]
fn encrypted_private_key_requests_passphrase_automatically() {
    let directory = TestDirectory::new();
    let keys = directory.path("keys");
    let input = directory.path("message.txt");
    let encrypted = directory.path("message.enc");
    let decrypted = directory.path("message.out");
    fs::write(&input, b"secret message").unwrap();

    application::generate_keypair(&keys, Some(b"correct horse"), KeyAlgorithm::Rsa).unwrap();
    application::encrypt(&input, &encrypted, &keys.join("public_key.pem"), None).unwrap();
    let wrong_passphrase = application::decrypt(
        &encrypted,
        &decrypted,
        &keys.join("private_key.pem"),
        || Ok(b"wrong passphrase".to_vec()),
    )
    .unwrap_err();
    assert!(matches!(wrong_passphrase, AppError::InvalidPassphrase));

    let mut prompts = 0;
    application::decrypt(
        &encrypted,
        &decrypted,
        &keys.join("private_key.pem"),
        || {
            prompts += 1;
            Ok(b"correct horse".to_vec())
        },
    )
    .unwrap();
    assert_eq!(prompts, 1);
    assert_eq!(fs::read(decrypted).unwrap(), b"secret message");
}

#[test]
fn authentication_failure_preserves_existing_output() {
    let directory = TestDirectory::new();
    let keys = directory.path("keys");
    let input = directory.path("input.txt");
    let encrypted = directory.path("input.enc");
    let output = directory.path("output.txt");
    fs::write(&input, b"authenticated plaintext").unwrap();
    fs::write(&output, b"existing safe output").unwrap();
    application::generate_keypair(&keys, None, KeyAlgorithm::X25519).unwrap();
    application::encrypt(&input, &encrypted, &keys.join("public_key.pem"), None).unwrap();

    let original = fs::read(&encrypted).unwrap();
    let mut damaged = original.clone();
    let ciphertext_index = damaged.len() - LEGACY_TAG_SIZE - 1;
    damaged[ciphertext_index] ^= 0x80;
    fs::write(&encrypted, damaged).unwrap();
    let error = application::decrypt(
        &encrypted,
        &output,
        &keys.join("private_key.pem"),
        || unreachable!(),
    )
    .unwrap_err();

    assert!(matches!(error, AppError::AuthenticationFailed));
    assert_eq!(fs::read(&output).unwrap(), b"existing safe output");

    // Version 1 authenticates algorithm metadata, key material, and nonce as AAD.
    let mut damaged_header = original;
    let nonce_index = PREAMBLE_SIZE + 12 + 32;
    damaged_header[nonce_index] ^= 0x40;
    fs::write(&encrypted, damaged_header).unwrap();
    let error = application::decrypt(
        &encrypted,
        &output,
        &keys.join("private_key.pem"),
        || unreachable!(),
    )
    .unwrap_err();
    assert!(matches!(error, AppError::AuthenticationFailed));
    assert_eq!(fs::read(&output).unwrap(), b"existing safe output");
}

#[test]
fn decrypts_files_written_by_the_legacy_layout() {
    check_legacy_compatibility(None);
}

#[test]
fn legacy_files_support_encrypted_private_keys() {
    check_legacy_compatibility(Some(b"legacy passphrase"));
}

fn check_legacy_compatibility(passphrase: Option<&[u8]>) {
    let directory = TestDirectory::new();
    let keys = KeyAlgorithm::Rsa
        .key_establishment()
        .generate_keypair(passphrase)
        .unwrap();
    let private_key_path = directory.path("private.pem");
    let encrypted_path = directory.path("legacy.enc");
    let output_path = directory.path("output.bin");
    fs::write(&private_key_path, keys.private_key_pem).unwrap();

    let plaintext = b"data produced with the original file layout";
    let data_key = [0x2a_u8; 32];
    let public_key = PKey::public_key_from_pem(&keys.public_key_pem).unwrap();
    let mut key_encrypter = Encrypter::new(&public_key).unwrap();
    key_encrypter.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    let mut key_material = vec![0_u8; key_encrypter.encrypt_len(&data_key).unwrap()];
    let key_material_len = key_encrypter.encrypt(&data_key, &mut key_material).unwrap();
    key_material.truncate(key_material_len);
    let nonce = [0x17_u8; LEGACY_NONCE_SIZE];
    let mut crypter = Crypter::new(
        Cipher::aes_256_gcm(),
        Mode::Encrypt,
        &data_key,
        Some(&nonce),
    )
    .unwrap();
    let mut ciphertext = vec![0_u8; plaintext.len() + Cipher::aes_256_gcm().block_size()];
    let mut written = crypter.update(plaintext, &mut ciphertext).unwrap();
    written += crypter.finalize(&mut ciphertext[written..]).unwrap();
    ciphertext.truncate(written);
    let mut tag = [0_u8; LEGACY_TAG_SIZE];
    crypter.get_tag(&mut tag).unwrap();

    let mut legacy_file = Vec::new();
    legacy_file.extend_from_slice(LEGACY_MAGIC);
    legacy_file.extend_from_slice(&key_material);
    legacy_file.extend_from_slice(&nonce);
    legacy_file.extend_from_slice(&ciphertext);
    legacy_file.extend_from_slice(&tag);
    fs::write(&encrypted_path, &legacy_file).unwrap();

    let mut prompts = 0;
    application::decrypt(&encrypted_path, &output_path, &private_key_path, || {
        prompts += 1;
        Ok(passphrase
            .expect("unencrypted keys must not prompt")
            .to_vec())
    })
    .unwrap();
    assert_eq!(prompts, usize::from(passphrase.is_some()));
    assert_eq!(fs::read(&output_path).unwrap(), plaintext);

    // Legacy authentication failures must also preserve an existing destination.
    *legacy_file.last_mut().unwrap() ^= 1;
    fs::write(&encrypted_path, legacy_file).unwrap();
    let error = application::decrypt(&encrypted_path, &output_path, &private_key_path, || {
        Ok(passphrase
            .expect("unencrypted keys must not prompt")
            .to_vec())
    })
    .unwrap_err();
    assert!(matches!(error, AppError::AuthenticationFailed));
    assert_eq!(fs::read(&output_path).unwrap(), plaintext);
}

const CHUNK_SIZE: usize = 1024 * 1024;
const TAG_SIZE: usize = 16;

/// Splits a current-version file into its header and stored chunks.
fn split_chunks(encoded: &[u8], plaintext_len: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let chunk_count = plaintext_len / CHUNK_SIZE + 1;
    let header_len = encoded.len() - plaintext_len - chunk_count * TAG_SIZE;
    let (header, body) = encoded.split_at(header_len);
    let chunks = body
        .chunks(CHUNK_SIZE + TAG_SIZE)
        .map(<[u8]>::to_vec)
        .collect::<Vec<_>>();
    assert_eq!(chunks.len(), chunk_count);
    (header.to_vec(), chunks)
}

#[test]
fn chunked_files_reject_reordering_removal_truncation_and_extension() {
    let directory = TestDirectory::new();
    let keys = directory.path("keys");
    let input = directory.path("input.bin");
    let encrypted = directory.path("input.enc");
    let damaged = directory.path("damaged.enc");
    let output = directory.path("output.bin");
    application::generate_keypair(&keys, None, KeyAlgorithm::X25519).unwrap();

    for plaintext_len in [2 * CHUNK_SIZE, 2 * CHUNK_SIZE + CHUNK_SIZE / 2] {
        let plaintext: Vec<u8> = (0..plaintext_len)
            .map(|index| (index % 253) as u8)
            .collect();
        fs::write(&input, &plaintext).unwrap();
        application::encrypt(&input, &encrypted, &keys.join("public_key.pem"), None).unwrap();
        let encoded = fs::read(&encrypted).unwrap();
        let (header, chunks) = split_chunks(&encoded, plaintext_len);
        assert_eq!(
            &header[header.len() - 4..],
            &(CHUNK_SIZE as u32).to_be_bytes()
        );

        let join = |chunks: &[Vec<u8>]| [header.clone(), chunks.concat()].concat();
        let last = chunks.len() - 1;
        let mut reordered = chunks.clone();
        reordered.swap(0, 1);
        let mut final_duplicated = chunks.clone();
        final_duplicated.push(chunks[last].clone());
        let mut other_chunk_size = encoded.clone();
        other_chunk_size[header.len() - 1] ^= 0x01;
        let cases = [
            ("reordered", join(&reordered)),
            (
                "middle chunk removed",
                join(&[chunks[0].clone(), chunks[last].clone()]),
            ),
            ("final chunk removed", join(&chunks[..last])),
            ("final chunk duplicated", join(&final_duplicated)),
            ("one byte truncated", encoded[..encoded.len() - 1].to_vec()),
            ("one byte appended", [&encoded[..], &[0]].concat()),
            ("chunk size changed", other_chunk_size),
        ];
        for (name, bytes) in cases {
            fs::write(&damaged, bytes).unwrap();
            let error = application::decrypt(
                &damaged,
                &output,
                &keys.join("private_key.pem"),
                || unreachable!(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    AppError::AuthenticationFailed | AppError::InvalidFormat(_)
                ),
                "{plaintext_len} {name}: {error}"
            );
            assert!(!output.exists(), "{plaintext_len} {name}");
        }

        application::decrypt(
            &encrypted,
            &output,
            &keys.join("private_key.pem"),
            || unreachable!(),
        )
        .unwrap();
        assert_eq!(fs::read(&output).unwrap(), plaintext);
        fs::remove_file(&output).unwrap();
    }
}

#[test]
fn decrypts_version_one_single_stream_files() {
    let directory = TestDirectory::new();
    let encrypted = directory.path("version1.enc");
    let output = directory.path("output.bin");
    let private_key = directory.path("private.pem");
    let keys = KeyAlgorithm::X25519
        .key_establishment()
        .generate_keypair(None)
        .unwrap();
    fs::write(&private_key, &keys.private_key_pem).unwrap();
    let plaintext: Vec<u8> = (0..2 * CHUNK_SIZE + 77)
        .map(|index| (index % 241) as u8)
        .collect();

    for (cipher, cipher_id) in [
        (Cipher::aes_256_gcm(), 1_u16),
        (Cipher::chacha20_poly1305(), 2),
    ] {
        let encapsulation = KeyAlgorithm::X25519
            .key_establishment()
            .encapsulate(&keys.public_key_pem)
            .unwrap();
        let nonce = [0x5a_u8; 12];
        let mut header = preamble(VERSION_1).to_vec();
        header.extend_from_slice(&2_u16.to_be_bytes());
        header.extend_from_slice(&cipher_id.to_be_bytes());
        header.extend_from_slice(&(encapsulation.key_material.len() as u32).to_be_bytes());
        header.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
        header.extend_from_slice(&(TAG_SIZE as u16).to_be_bytes());
        header.extend_from_slice(&encapsulation.key_material);
        header.extend_from_slice(&nonce);

        let mut crypter =
            Crypter::new(cipher, Mode::Encrypt, &encapsulation.data_key, Some(&nonce)).unwrap();
        crypter.aad_update(&header).unwrap();
        let mut ciphertext = vec![0_u8; plaintext.len() + cipher.block_size()];
        let mut written = crypter.update(&plaintext, &mut ciphertext).unwrap();
        written += crypter.finalize(&mut ciphertext[written..]).unwrap();
        ciphertext.truncate(written);
        let mut tag = [0_u8; TAG_SIZE];
        crypter.get_tag(&mut tag).unwrap();
        let mut file = [header, ciphertext, tag.to_vec()].concat();

        fs::write(&encrypted, &file).unwrap();
        application::decrypt(&encrypted, &output, &private_key, || unreachable!()).unwrap();
        assert_eq!(fs::read(&output).unwrap(), plaintext, "cipher {cipher_id}");

        *file.last_mut().unwrap() ^= 1;
        fs::write(&encrypted, &file).unwrap();
        let error =
            application::decrypt(&encrypted, &output, &private_key, || unreachable!()).unwrap_err();
        assert!(matches!(error, AppError::AuthenticationFailed));
        assert_eq!(fs::read(&output).unwrap(), plaintext);
    }
}
