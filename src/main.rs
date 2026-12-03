#![deny(unsafe_code)]

mod application;
mod cli;
mod crypto;
mod error;
mod file_format;
mod io;
mod pipeline;
mod progress;

// Binary-only crate: these tests need crate internals, so they build into the binary's tests.
#[cfg(test)]
#[path = "../tests/compatibility.rs"]
mod compatibility;

fn main() {
    if let Err(error) = cli::run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
