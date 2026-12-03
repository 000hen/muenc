# muenc

A command-line tool for streaming authenticated file encryption with bounded
memory and versioned algorithm metadata.

- Key types: RSA-OAEP-SHA256, X25519-HKDF-SHA256, and hybrid post-quantum
  X25519 + ML-KEM-768 with HKDF-SHA256. Data ciphers: AES-256-GCM and
  ChaCha20-Poly1305. Any key type works with either cipher.
- Selects the key type from the public key and decryption from the file header.
- Encrypts in independently authenticated 1 MiB chunks across all CPU cores.
- Reads files from earlier releases: version-1 single-stream files and the
  original unversioned RSA/AES format.
- Authenticates before publishing plaintext, including stdout, and uses
  temporary files to preserve existing outputs on failure.

## Setup

Install Rust with support for edition 2024 and OpenSSL 3 development files.
X25519 + ML-KEM-768 keys, the default key type, need OpenSSL 3.5 or newer at
run time; older versions report the version mismatch.

To build OpenSSL from source instead, enable the `vendored` feature
(`--features vendored`). This needs the native C build tools; on Windows, put a
native Windows Perl (such as Strawberry Perl) before MSYS Perl in `PATH`.

## Installation

From the repository root:

```powershell
cargo install --path . --locked
```

Ensure Cargo's binary directory is in `PATH`. To build without installing:

```powershell
cargo build --release --locked
```

The binary is `target/release/muenc` (`target\release\muenc.exe` on Windows).

## Usage

Generate a key pair, then encrypt and decrypt a file:

```powershell
muenc generate --output keys
muenc encrypt --input plain.txt --key keys/public_key.pem
muenc decrypt --input plain.txt.enc --key keys/private_key.pem
```

Keys default to `~/.muenc` when `generate --output` is omitted; encryption and
decryption use those keys when `--key` is omitted. Existing keys require
`--force` to replace. Private keys are created with mode `0600` on Unix.
All temporary outputs also use private permissions on Unix. If publishing the
private key fails, generation attempts to restore the previous public key and
reports any restoration failure. Updating two key files is not atomic across
process termination or system failure; back up existing keys before replacing them.

`generate --algorithm` selects the key type: `x25519-mlkem768` (default),
`x25519`, or `rsa`. The data cipher is chosen when encrypting with
`--cipher aes-256-gcm` or `--cipher chacha20-poly1305`; without it, RSA keys use
AES-256-GCM and the other key types use ChaCha20-Poly1305. Decryption reads the
key type and cipher from the file header.

```powershell
muenc generate --output keys --algorithm x25519
muenc encrypt --input plain.txt --key keys/public_key.pem --cipher aes-256-gcm
```

The former names `rsa-aes-256-gcm`, `x25519-chacha20-poly1305`, and
`x25519-mlkem768-chacha20-poly1305` are still accepted as `--algorithm` values
and select only the key type.

Hybrid key files contain two PEM blocks, ML-KEM-768 first and X25519 second;
keep both blocks together.

Key generation prompts for a private-key passphrase; leave it blank for an
unencrypted key. Decryption prompts only for encrypted keys. Passphrases are
never accepted as command-line arguments. Keep the private key and its
passphrase safe: losing either makes encrypted files unrecoverable.

Encryption appends `.enc` to the input path by default. Decryption removes
`.enc`, or appends `.dec` when that suffix is absent. Use `--output` to choose a
destination, `--input -` for stdin, or `--output -` for stdout.

Run `muenc --help` or `muenc <subcommand> --help` for all options.

## Development

Unit tests live beside their modules; integration tests are in
`tests/compatibility.rs`, which builds into the binary's tests because the crate
has no library target. `tests/fixtures` holds files written by earlier
releases and by `tests/fixtures/generate.py`, an independent implementation of
the file format. Hybrid tests run only when the linked OpenSSL supports
ML-KEM-768, so also test with `--features vendored`.

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --features vendored
```

## License

MIT. See [LICENSE](LICENSE).
