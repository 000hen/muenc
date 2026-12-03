use std::{fs, io, path::Path};

use zeroize::Zeroizing;

use crate::{
    crypto::{
        CHUNK_SIZE, CipherAlgorithm, Decryptor, KeyAlgorithm, Secret, TAG_SIZE, is_encrypted_pem,
        method_for_header, prepare_encryption,
    },
    error::{AppError, Result, io_error},
    file_format,
    io::{Output, open_input},
    pipeline,
    progress::Progress,
};

pub const PRIVATE_KEY_FILE: &str = "private_key.pem";
pub const PUBLIC_KEY_FILE: &str = "public_key.pem";

/// Reports whether keys exist, refusing to continue over them without `force`.
pub fn keypair_exists(directory: &Path, force: bool) -> Result<bool> {
    let exists = [PUBLIC_KEY_FILE, PRIVATE_KEY_FILE]
        .iter()
        .any(|name| directory.join(name).exists());
    if exists && !force {
        return Err(AppError::KeypairAlreadyExists(directory.to_path_buf()));
    }
    Ok(exists)
}

pub fn generate_keypair(
    output_directory: &Path,
    passphrase: Option<&[u8]>,
    algorithm: KeyAlgorithm,
) -> Result<()> {
    fs::create_dir_all(output_directory).map_err(io_error(
        "create the key output directory",
        output_directory,
    ))?;
    let keypair = algorithm.key_establishment().generate_keypair(passphrase)?;
    let private_path = output_directory.join(PRIVATE_KEY_FILE);
    let public_path = output_directory.join(PUBLIC_KEY_FILE);
    let private = Output::with(&private_path, &keypair.private_key_pem)?;
    let public = Output::with(&public_path, &keypair.public_key_pem)?;
    // Stage the previous public key before publishing either replacement.
    let previous_public = match fs::read(&public_path) {
        Ok(bytes) => Some(Output::with(&public_path, &bytes)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(AppError::io("back up the public key", &public_path, error)),
    };
    public.commit()?;
    let Err(error) = private.commit() else {
        return Ok(());
    };
    let rollback = match previous_public {
        Some(backup) => backup.commit(),
        None => fs::remove_file(&public_path)
            .map_err(io_error("remove the new public key", &public_path)),
    };
    match rollback {
        Ok(()) => Err(error),
        Err(rollback) => Err(AppError::KeypairRollback {
            publication: Box::new(error),
            rollback: Box::new(rollback),
        }),
    }
}

/// Encrypts with `cipher`, or the public key type's default cipher when it is `None`.
pub fn encrypt(
    input_path: &Path,
    output_path: &Path,
    public_key_path: &Path,
    cipher: Option<CipherAlgorithm>,
) -> Result<()> {
    let public_key_pem =
        fs::read(public_key_path).map_err(io_error("read the public key", public_key_path))?;
    let session = prepare_encryption(&public_key_pem, cipher)?;

    let mut input = open_input(input_path)?;
    let mut output = Output::new(output_path)?;
    output.write(&session.header)?;
    let mut progress = Progress::new("Encrypting", input.size);
    pipeline::run_chunks(
        &mut *input.reader,
        input_path,
        &mut output,
        true,
        CHUNK_SIZE,
        &session.cipher,
        &mut progress,
    )?;
    output.commit()?;
    progress.finish();
    Ok(())
}

pub fn decrypt(
    input_path: &Path,
    output_path: &Path,
    private_key_path: &Path,
    request_passphrase: impl FnOnce() -> Result<Secret>,
) -> Result<()> {
    let private_key_pem = Zeroizing::new(
        fs::read(private_key_path).map_err(io_error("read the private key", private_key_path))?,
    );
    let mut input = open_input(input_path)?;
    let header = file_format::read_header(&mut *input.reader)?;
    let method = method_for_header(header)?;
    // Malformed keys are rejected once, by the method that loads them.
    let passphrase = is_encrypted_pem(&private_key_pem)
        .then(request_passphrase)
        .transpose()?;
    let session = method.prepare_decryption(
        &mut *input.reader,
        &private_key_pem,
        passphrase.as_deref().map(Vec::as_slice),
    )?;
    let remaining = |overhead: usize| input.size.map(|size| size.saturating_sub(overhead as u64));

    let mut output = Output::new(output_path)?;
    let progress = match session.decryptor {
        Decryptor::Stream(decryptor) => {
            let mut progress =
                Progress::new("Decrypting", remaining(session.header_size + TAG_SIZE));
            pipeline::decrypt_stream(
                decryptor,
                &mut *input.reader,
                input_path,
                &mut output,
                &mut progress,
            )?;
            progress
        }
        Decryptor::Chunked { cipher, chunk_size } => {
            let mut progress = Progress::new("Decrypting", remaining(session.header_size));
            pipeline::run_chunks(
                &mut *input.reader,
                input_path,
                &mut output,
                false,
                chunk_size + TAG_SIZE,
                &cipher,
                &mut progress,
            )?;
            progress
        }
    };
    output.commit()?;
    progress.finish();
    Ok(())
}
