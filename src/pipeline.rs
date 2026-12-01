use std::{
    io::{ErrorKind, Read, Write},
    path::Path,
    sync::mpsc::{Receiver, SyncSender, sync_channel},
    thread,
};

use crate::{AppError, Result};

const CHUNK_SIZE: usize = 1024 * 1024;
const CHUNKS_IN_FLIGHT: usize = 4;

type Chunk = (Vec<u8>, usize);

pub struct Source<'a, R> {
    pub reader: &'a mut R,
    pub path: &'a Path,
    pub action: &'static str,
}

pub struct Sink<'a, W> {
    pub writer: &'a mut W,
    pub path: &'a Path,
}

/// Reads, transforms, and writes chunks concurrently and in order. The last `holdback` input
/// bytes are not transformed; they are returned instead.
pub fn run<R, W>(
    source: Source<'_, R>,
    sink: Sink<'_, W>,
    holdback: usize,
    mut transform: impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<Vec<u8>>
where
    R: Read + Send,
    W: Write + Send,
{
    let (empty_sender, empty_receiver) = sync_channel(CHUNKS_IN_FLIGHT);
    let (read_sender, read_receiver) = sync_channel::<Chunk>(CHUNKS_IN_FLIGHT);
    let (write_sender, write_receiver) = sync_channel::<Chunk>(CHUNKS_IN_FLIGHT);
    for _ in 0..CHUNKS_IN_FLIGHT {
        empty_sender
            .send(vec![0_u8; CHUNK_SIZE.max(holdback * 2)])
            .expect("receiver is alive");
    }

    thread::scope(|scope| {
        let reader =
            scope.spawn(move || read_chunks(source, holdback, empty_receiver, read_sender));
        let writer = scope.spawn(move || write_chunks(sink, write_receiver, empty_sender));

        let transformed = read_receiver.iter().try_for_each(|(mut buffer, length)| {
            transform(&mut buffer[..length])?;
            // A closed writer reports its own error below.
            let _ = write_sender.send((buffer, length));
            Ok(())
        });
        drop(read_receiver);
        drop(write_sender);

        let written = writer.join().expect("writer thread panicked");
        let remainder = reader.join().expect("reader thread panicked");
        transformed?;
        written?;
        remainder
    })
}

fn read_chunks<R: Read>(
    source: Source<'_, R>,
    holdback: usize,
    empty: Receiver<Vec<u8>>,
    full: SyncSender<Chunk>,
) -> Result<Vec<u8>> {
    let mut carry = Vec::with_capacity(holdback);
    while let Ok(mut buffer) = empty.recv() {
        buffer[..carry.len()].copy_from_slice(&carry);
        let mut filled = carry.len();
        let mut end_of_input = false;
        while filled < buffer.len() {
            match source.reader.read(&mut buffer[filled..]) {
                Ok(0) => {
                    end_of_input = true;
                    break;
                }
                Ok(count) => filled += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(AppError::io(source.action, source.path, error)),
            }
        }

        let ready = filled.saturating_sub(holdback);
        carry.clear();
        carry.extend_from_slice(&buffer[ready..filled]);
        if ready > 0 && full.send((buffer, ready)).is_err() {
            break;
        }
        if end_of_input {
            break;
        }
    }
    Ok(carry)
}

fn write_chunks<W: Write>(
    sink: Sink<'_, W>,
    full: Receiver<Chunk>,
    empty: SyncSender<Vec<u8>>,
) -> Result<()> {
    for (buffer, length) in full {
        sink.writer
            .write_all(&buffer[..length])
            .map_err(|error| AppError::io("write the output file", sink.path, error))?;
        let _ = empty.send(buffer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::*;

    fn invert(input: &[u8], holdback: usize) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut reader = Cursor::new(input.to_vec());
        let mut output = Vec::new();
        let remainder = run(
            Source {
                reader: &mut reader,
                path: Path::new("input"),
                action: "read",
            },
            Sink {
                writer: &mut output,
                path: Path::new("output"),
            },
            holdback,
            |chunk| {
                chunk.iter_mut().for_each(|byte| *byte = !*byte);
                Ok(())
            },
        )?;
        Ok((output, remainder))
    }

    #[test]
    fn transforms_everything_but_the_holdback_in_order() {
        let input: Vec<u8> = (0..CHUNK_SIZE * 3 + 123).map(|i| i as u8).collect();
        let (output, remainder) = invert(&input, 16).unwrap();
        let (body, tail) = input.split_at(input.len() - 16);
        assert_eq!(output, body.iter().map(|byte| !byte).collect::<Vec<_>>());
        assert_eq!(remainder, tail);
    }

    #[test]
    fn short_input_is_returned_untouched() {
        assert_eq!(
            invert(b"short", 16).unwrap(),
            (Vec::new(), b"short".to_vec())
        );
        assert_eq!(invert(b"", 16).unwrap(), (Vec::new(), Vec::new()));
    }

    #[test]
    fn transform_errors_stop_the_pipeline() {
        let mut reader = io::repeat(0);
        let mut output = Vec::new();
        let result = run(
            Source {
                reader: &mut reader,
                path: Path::new("input"),
                action: "read",
            },
            Sink {
                writer: &mut output,
                path: Path::new("output"),
            },
            0,
            |_| Err(AppError::AuthenticationFailed),
        );
        assert!(matches!(result, Err(AppError::AuthenticationFailed)));
    }

    #[test]
    fn write_errors_stop_the_pipeline() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disk full"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut reader = io::repeat(0);
        let result = run(
            Source {
                reader: &mut reader,
                path: Path::new("input"),
                action: "read",
            },
            Sink {
                writer: &mut Broken,
                path: Path::new("output"),
            },
            0,
            |_| Ok(()),
        );
        assert!(matches!(result, Err(AppError::Io { .. })));
    }
}
