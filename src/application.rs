use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use crate::{
    AppError, Result,
    crypto::{
        CipherAlgorithm, Decryptor, KeyAlgorithm, is_encrypted_pem, method_for_header,
        prepare_encryption,
    },
    file_format,
    io::{TransactionalOutput, open_input},
    pipeline::{self, Layout, Sink, Source},
    progress::Progress,
};

const STREAM_CHUNK_SIZE: usize = 1024 * 1024;
const DEFAULT_KEY_DIRECTORY: &str = ".muenc";
const PRIVATE_KEY_FILE: &str = "private_key.pem";
const PUBLIC_KEY_FILE: &str = "public_key.pem";

pub fn generate_keypair(
    output_directory: &Path,
    passphrase: Option<&[u8]>,
    algorithm: KeyAlgorithm,
) -> Result<()> {
    fs::create_dir_all(output_directory).map_err(|error| {
        AppError::io("create the key output directory", output_directory, error)
    })?;
    let keypair = algorithm.key_establishment().generate_keypair(passphrase)?;
    let private_path = output_directory.join(PRIVATE_KEY_FILE);
    let public_path = output_directory.join(PUBLIC_KEY_FILE);

    let mut private_output = TransactionalOutput::new(&private_path)?;
    let mut public_output = TransactionalOutput::new(&public_path)?;
    write_output(&mut private_output, &keypair.private_key_pem, &private_path)?;
    write_output(&mut public_output, &keypair.public_key_pem, &public_path)?;
    // Stage the previous public key before publishing either replacement.
    let previous_public = match fs::read(&public_path) {
        Ok(bytes) => {
            let mut backup = TransactionalOutput::new(&public_path)?;
            write_output(&mut backup, &bytes, &public_path)?;
            Some(backup)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(AppError::io("back up the public key", &public_path, error)),
    };
    public_output.commit()?;
    if let Err(error) = private_output.commit() {
        let rollback = match previous_public {
            Some(backup) => backup.commit(),
            None => fs::remove_file(&public_path)
                .map_err(|error| AppError::io("remove the new public key", &public_path, error)),
        };
        if let Err(rollback) = rollback {
            return Err(AppError::KeypairRollback {
                publication: Box::new(error),
                rollback: Box::new(rollback),
            });
        }
        return Err(error);
    }
    Ok(())
}

/// Encrypts with `cipher`, or the public key type's default cipher when it is `None`.
pub fn encrypt(
    input_path: &Path,
    output_path: &Path,
    public_key_path: &Path,
    cipher: Option<CipherAlgorithm>,
) -> Result<()> {
    let public_key_pem = read_file(public_key_path, "read the public key")?;
    let session = prepare_encryption(&public_key_pem, cipher)?;
    let tag_size = session.tag_size;

    let mut input = open_input(input_path)?;
    let mut output = TransactionalOutput::new(output_path)?;
    write_output(&mut output, &session.header, output_path)?;
    let mut progress = Progress::new("Encrypting", input.size);
    pipeline::run(
        Source {
            reader: &mut input.reader,
            path: input_path,
            action: "read the input file",
        },
        Sink {
            writer: &mut output,
            path: output_path,
        },
        Layout::parallel(session.chunk_size, tag_size),
        |buffer, block| {
            let (data, tag) = buffer[..block.length + tag_size].split_at_mut(block.length);
            session.cipher.seal(block.index, block.last, data, tag)?;
            Ok(block.length + tag_size)
        },
        |count| progress.advance(count),
    )?;
    output.commit()?;
    progress.finish();
    Ok(())
}

pub fn decrypt<F>(
    input_path: &Path,
    output_path: &Path,
    private_key_path: &Path,
    request_passphrase: F,
) -> Result<()>
where
    F: FnOnce() -> Result<Vec<u8>>,
{
    let private_key_pem = read_file(private_key_path, "read the private key")?;
    let mut input = open_input(input_path)?;
    let header = file_format::read_header(&mut input.reader)?;
    let method = method_for_header(&header)?;
    // Malformed keys are rejected once, by the method that loads them.
    let passphrase = is_encrypted_pem(&private_key_pem)
        .then(request_passphrase)
        .transpose()?;
    let session = method.prepare_decryption(
        &mut input.reader,
        header,
        &private_key_pem,
        passphrase.as_deref(),
    )?;
    let tag_size = session.tag_size;

    let mut output = TransactionalOutput::new(output_path)?;
    let mut progress = Progress::new(
        "Decrypting",
        input
            .size
            .map(|size| size.saturating_sub(session.header_size as u64)),
    );
    let source = Source {
        reader: &mut input.reader,
        path: input_path,
        action: "read the encrypted file",
    };
    let sink = Sink {
        writer: &mut output,
        path: output_path,
    };
    match session.decryptor {
        Decryptor::Chunked { cipher, chunk_size } => {
            pipeline::run(
                source,
                sink,
                Layout::parallel(chunk_size + tag_size, 0),
                |buffer, block| {
                    let length = block.length.checked_sub(tag_size).ok_or_else(missing_tag)?;
                    let (data, tag) = buffer[..block.length].split_at_mut(length);
                    cipher.open(block.index, block.last, data, tag)?;
                    Ok(length)
                },
                |count| progress.advance(count),
            )?;
        }
        Decryptor::Stream(decryptor) => {
            let decryptor = Mutex::new(decryptor);
            let tag = pipeline::run(
                source,
                sink,
                Layout::sequential(STREAM_CHUNK_SIZE, tag_size),
                |buffer, block| {
                    decryptor
                        .lock()
                        .expect("decryptor lock")
                        .update_in_place(&mut buffer[..block.length])?;
                    Ok(block.length)
                },
                |count| progress.advance(count),
            )?;
            if tag.len() != tag_size {
                return Err(missing_tag());
            }
            let mut decryptor = decryptor.into_inner().expect("decryptor lock");
            decryptor.set_authentication_tag(&tag)?;
            decryptor.finalize(&mut [])?;
        }
    }
    output.commit()?;
    progress.finish();
    Ok(())
}

fn missing_tag() -> AppError {
    AppError::InvalidFormat("missing or incomplete authentication tag".into())
}

fn read_file(path: &Path, action: &'static str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|error| AppError::io(action, path, error))
}

fn write_output(writer: &mut dyn Write, bytes: &[u8], path: &Path) -> Result<()> {
    writer
        .write_all(bytes)
        .map_err(|error| AppError::io("write the output file", path, error))
}

pub fn default_encrypted_path(input: &Path) -> PathBuf {
    PathBuf::from(format!("{}.enc", input.display()))
}

pub fn default_key_directory() -> Result<PathBuf> {
    env::home_dir()
        .map(|home| home.join(DEFAULT_KEY_DIRECTORY))
        .ok_or(AppError::HomeDirectoryUnavailable)
}

pub fn default_public_key_path() -> Result<PathBuf> {
    Ok(public_key_path(&default_key_directory()?))
}

pub fn default_private_key_path() -> Result<PathBuf> {
    Ok(private_key_path(&default_key_directory()?))
}

pub fn keypair_exists(directory: &Path) -> bool {
    public_key_path(directory).exists() || private_key_path(directory).exists()
}

fn public_key_path(directory: &Path) -> PathBuf {
    directory.join(PUBLIC_KEY_FILE)
}

fn private_key_path(directory: &Path) -> PathBuf {
    directory.join(PRIVATE_KEY_FILE)
}

pub fn default_decrypted_path(input: &Path) -> PathBuf {
    match input.to_string_lossy().strip_suffix(".enc") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(format!("{}.dec", input.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_output_appends_the_legacy_suffix() {
        assert_eq!(
            default_encrypted_path(Path::new("documents/report.txt")),
            PathBuf::from("documents/report.txt.enc")
        );
    }

    #[test]
    fn decrypted_output_removes_only_the_final_suffix() {
        assert_eq!(
            default_decrypted_path(Path::new("archive.enc.enc")),
            PathBuf::from("archive.enc")
        );
    }

    #[test]
    fn decrypted_output_uses_dec_when_suffix_is_absent() {
        assert_eq!(
            default_decrypted_path(Path::new("archive.bin")),
            PathBuf::from("archive.bin.dec")
        );
    }

    #[test]
    fn either_key_file_marks_a_keypair_as_existing() {
        let directory =
            std::env::temp_dir().join(format!("muenc-key-existence-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();

        assert!(!keypair_exists(&directory));
        fs::write(directory.join(PRIVATE_KEY_FILE), b"private").unwrap();
        assert!(keypair_exists(&directory));

        fs::remove_dir_all(directory).unwrap();
    }
}
