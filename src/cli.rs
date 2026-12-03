use std::{
    env,
    path::{Path, PathBuf},
};

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use crate::{
    application::{self, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE, keypair_exists},
    crypto::{CipherAlgorithm, KeyAlgorithm},
    error::{AppError, Result},
};

const DEFAULT_KEY_DIRECTORY: &str = ".muenc";

#[derive(Parser, Debug)]
#[command(
    name = "muenc",
    about = "Stream files through authenticated public-key encryption",
    version,
    author,
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a public/private key pair.
    Generate {
        /// Directory for public_key.pem and private_key.pem. Defaults to ~/.muenc.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Key type for the generated key pair; the data cipher is chosen at encryption.
        #[arg(short, long, value_enum, default_value = "x25519-mlkem768")]
        algorithm: KeyAlgorithm,
        /// Replace an existing public/private key pair.
        #[arg(long)]
        force: bool,
    },
    /// Encrypt a file using a public key.
    Encrypt {
        /// Input file, or '-' for stdin.
        #[arg(short, long)]
        input: PathBuf,
        /// Output file, or '-' for stdout. Defaults to INPUT.enc.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// PEM public key used to encrypt the file. Defaults to ~/.muenc/public_key.pem.
        #[arg(short, long)]
        key: Option<PathBuf>,
        /// Data cipher. Defaults to aes-256-gcm for RSA keys and chacha20-poly1305 otherwise.
        #[arg(short, long, value_enum)]
        cipher: Option<CipherAlgorithm>,
    },
    /// Decrypt and authenticate a file using a private key.
    Decrypt {
        /// Encrypted input file, or '-' for stdin.
        #[arg(short, long)]
        input: PathBuf,
        /// Output file, or '-' for stdout. Defaults to removing .enc.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// PEM private key used to decrypt the file. Defaults to ~/.muenc/private_key.pem.
        #[arg(short, long)]
        key: Option<PathBuf>,
    },
}

pub fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Generate {
            output,
            algorithm,
            force,
        } => {
            let output = output.map_or_else(default_key_directory, Ok)?;
            if keypair_exists(&output, force)? {
                eprintln!(
                    "warning: existing keys in {} will be overwritten; files encrypted with the old private key may become unrecoverable",
                    output.display()
                );
            }
            let passphrase = prompt_new_passphrase()?;
            application::generate_keypair(
                &output,
                passphrase.as_deref().map(String::as_bytes),
                algorithm,
            )?;
            eprintln!(
                "{} key pair saved to {}",
                algorithm.key_establishment().name(),
                output.display()
            );
            eprintln!("Keep private_key.pem safe; lost private keys cannot be recovered.");
        }
        Command::Encrypt {
            input,
            output,
            key,
            cipher,
        } => {
            let key = key.map_or_else(|| default_key_path(PUBLIC_KEY_FILE), Ok)?;
            let output = output.unwrap_or_else(|| default_encrypted_path(&input));
            application::encrypt(&input, &output, &key, cipher)?;
            eprintln!("Encrypted file saved to {}", output.display());
        }
        Command::Decrypt { input, output, key } => {
            let key = key.map_or_else(|| default_key_path(PRIVATE_KEY_FILE), Ok)?;
            let output = output.unwrap_or_else(|| default_decrypted_path(&input));
            application::decrypt(&input, &output, &key, || {
                prompt("Private-key passphrase: ")
                    .map(|passphrase| Zeroizing::new(passphrase.as_bytes().to_vec()))
            })?;
            eprintln!("Decrypted file saved to {}", output.display());
        }
    }
    Ok(())
}

fn prompt(message: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(message)
        .map(Zeroizing::new)
        .map_err(AppError::PassphraseInput)
}

fn prompt_new_passphrase() -> Result<Option<Zeroizing<String>>> {
    let passphrase = prompt("Private-key passphrase (leave blank for no passphrase): ")?;
    if passphrase.is_empty() {
        return Ok(None);
    }
    if *prompt("Confirm passphrase: ")? != *passphrase {
        return Err(AppError::PassphraseMismatch);
    }
    Ok(Some(passphrase))
}

fn default_key_directory() -> Result<PathBuf> {
    env::home_dir()
        .map(|home| home.join(DEFAULT_KEY_DIRECTORY))
        .ok_or(AppError::HomeDirectoryUnavailable)
}

fn default_key_path(file_name: &str) -> Result<PathBuf> {
    Ok(default_key_directory()?.join(file_name))
}

fn default_encrypted_path(input: &Path) -> PathBuf {
    PathBuf::from(format!("{}.enc", input.display()))
}

fn default_decrypted_path(input: &Path) -> PathBuf {
    match input.to_string_lossy().strip_suffix(".enc") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(format!("{}.dec", input.display())),
    }
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;
    use crate::io::is_stdio;

    #[test]
    fn default_paths_keep_the_original_suffix_rules() {
        assert_eq!(
            default_encrypted_path(Path::new("a/report.txt")),
            PathBuf::from("a/report.txt.enc")
        );
        assert_eq!(
            default_decrypted_path(Path::new("archive.enc.enc")),
            PathBuf::from("archive.enc")
        );
        assert_eq!(
            default_decrypted_path(Path::new("archive.bin")),
            PathBuf::from("archive.bin.dec")
        );
        assert!(is_stdio(Path::new("STDIO")) && is_stdio(Path::new("-")));
    }

    #[test]
    fn command_line_keeps_names_aliases_and_refuses_passphrases() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["muenc"], args].concat());
        let algorithm =
            |args: &[&str]| match parse(&[&["generate"], args].concat()).unwrap().command {
                Command::Generate { algorithm, .. } => algorithm,
                _ => unreachable!(),
            };
        assert_eq!(algorithm(&[]), KeyAlgorithm::X25519MlKem768);
        for (names, expected) in [
            (["rsa", "rsa-aes-256-gcm"], KeyAlgorithm::Rsa),
            (["x25519", "x25519-chacha20-poly1305"], KeyAlgorithm::X25519),
            (
                ["x25519-mlkem768", "x25519-mlkem768-chacha20-poly1305"],
                KeyAlgorithm::X25519MlKem768,
            ),
        ] {
            for name in names {
                assert_eq!(algorithm(&["-a", name]), expected);
            }
        }
        let cipher = |args: &[&str]| match parse(&[&["encrypt", "-i", "data"], args].concat())
            .unwrap()
            .command
        {
            Command::Encrypt { cipher, .. } => cipher,
            _ => unreachable!(),
        };
        assert_eq!(cipher(&[]), None);
        assert_eq!(
            cipher(&["-c", "aes-256-gcm"]),
            Some(CipherAlgorithm::Aes256Gcm)
        );
        assert_eq!(
            cipher(&["--cipher", "chacha20-poly1305"]),
            Some(CipherAlgorithm::ChaCha20Poly1305)
        );
        let kind = |args: &[&str]| parse(args).unwrap_err().kind();
        assert_eq!(
            kind(&["encrypt", "-i", "data", "-c", "aes-128-cbc"]),
            ErrorKind::InvalidValue
        );
        assert_eq!(
            kind(&["generate", "--passphrase", "leak"]),
            ErrorKind::UnknownArgument
        );
        assert_eq!(
            kind(&["decrypt", "-i", "data", "--passphrase", "leak"]),
            ErrorKind::UnknownArgument
        );
    }
}
