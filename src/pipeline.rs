use std::{io::Read, num::NonZero, path::Path, sync::mpsc::sync_channel, thread};

use crate::{
    crypto::{CHUNK_SIZE, ChunkCipher, StreamDecryptor, TAG_SIZE},
    error::{Result, io_error},
    io::Output,
    progress::Progress,
};

/// Seals or opens fixed-size chunks on every core and writes them in order.
///
/// Chunk `k` goes to worker `k mod n`, and the writer reads the workers' result channels
/// round-robin, so output order needs no bookkeeping. Stops at the first read, cipher, or write
/// error; memory stays bounded by the channel capacities.
pub fn run_chunks(
    input: &mut dyn Read,
    input_path: &Path,
    output: &mut Output,
    seal: bool,
    chunk_size: usize,
    chunks: &ChunkCipher,
    progress: &mut Progress,
) -> Result<()> {
    let workers = thread::available_parallelism().map_or(1, NonZero::get);
    let (recycle, recycled) = sync_channel::<Vec<u8>>(workers);
    thread::scope(|scope| {
        let (jobs, results): (Vec<_>, Vec<_>) = (0..workers)
            .map(|_| {
                let (job_sender, job_receiver) = sync_channel::<(u64, bool, Vec<u8>)>(1);
                let (result_sender, result_receiver) = sync_channel(1);
                scope.spawn(move || {
                    for (index, last, mut buffer) in job_receiver {
                        let consumed = buffer.len();
                        let result = chunks.apply(seal, index, last, &mut buffer);
                        if result_sender
                            .send(result.map(|()| (buffer, consumed)))
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                (job_sender, result_receiver)
            })
            .unzip();
        let writer = scope.spawn(move || -> Result<()> {
            for result in results
                .iter()
                .cycle()
                .map_while(|result| result.recv().ok())
            {
                let (buffer, consumed) = result?;
                output.write(&buffer)?;
                progress.advance(consumed);
                let _ = recycle.try_send(buffer);
            }
            Ok(())
        });
        let mut read = || -> Result<()> {
            for index in 0_u64.. {
                let mut buffer = recycled
                    .try_recv()
                    .unwrap_or_else(|_| Vec::with_capacity(chunk_size + TAG_SIZE));
                buffer.clear();
                input
                    .take(chunk_size as u64)
                    .read_to_end(&mut buffer)
                    .map_err(io_error("read the input file", input_path))?;
                let last = buffer.len() < chunk_size;
                if jobs[index as usize % workers]
                    .send((index, last, buffer))
                    .is_err()
                    || last
                {
                    break;
                }
            }
            Ok(())
        };
        let read = read();
        drop(jobs);
        let written = writer.join().expect("writer thread panicked");
        written.and(read)
    })
}

/// Decrypts a single-stream file whose authentication tag is its final `TAG_SIZE` bytes.
pub fn decrypt_stream(
    mut decryptor: StreamDecryptor,
    input: &mut dyn Read,
    input_path: &Path,
    output: &mut Output,
    progress: &mut Progress,
) -> Result<()> {
    let mut buffer = Vec::with_capacity(CHUNK_SIZE + TAG_SIZE);
    loop {
        let read = input
            .take(CHUNK_SIZE as u64)
            .read_to_end(&mut buffer)
            .map_err(io_error("read the encrypted file", input_path))?;
        let ready = buffer.len().saturating_sub(TAG_SIZE);
        decryptor.update(&mut buffer[..ready])?;
        output.write(&buffer[..ready])?;
        progress.advance(ready);
        buffer.drain(..ready);
        if read < CHUNK_SIZE {
            break;
        }
    }
    decryptor.finish(&buffer)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::{self, Cursor},
    };

    use zeroize::Zeroizing;

    use super::*;
    use crate::{
        compatibility::TestDirectory,
        crypto::{CipherAlgorithm, NONCE_SIZE},
        error::AppError,
    };

    #[test]
    fn read_errors_stop_and_discard_the_output() {
        struct Unplugged;
        impl Read for Unplugged {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("unplugged"))
            }
        }
        let directory = TestDirectory::new();
        let mut output = Output::new(&directory.path("output")).unwrap();
        let chunks = ChunkCipher::new(
            CipherAlgorithm::Aes256Gcm.data_cipher().openssl_cipher(),
            Zeroizing::new(vec![1; 32]),
            vec![2; NONCE_SIZE],
            Vec::new(),
        );
        let mut input = Cursor::new(vec![7; 3 * CHUNK_SIZE]).chain(Unplugged);
        let mut progress = Progress::new("Testing", None);
        let result = run_chunks(
            &mut input,
            Path::new("in"),
            &mut output,
            true,
            CHUNK_SIZE,
            &chunks,
            &mut progress,
        );
        assert!(matches!(
            result,
            Err(AppError::Io {
                action: "read the input file",
                ..
            })
        ));
        // Endless input stops at the first chunk that fails authentication.
        let result = run_chunks(
            &mut io::repeat(0),
            Path::new("in"),
            &mut output,
            false,
            64,
            &chunks,
            &mut progress,
        );
        assert!(matches!(result, Err(AppError::AuthenticationFailed)));
        drop(output);
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
    }
}
