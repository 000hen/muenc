use std::{
    collections::BTreeMap,
    io::{ErrorKind, Read, Write},
    num::NonZero,
    path::Path,
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

use crate::{AppError, Result};

pub struct Source<'a, R> {
    pub reader: &'a mut R,
    pub path: &'a Path,
    pub action: &'static str,
}

pub struct Sink<'a, W> {
    pub writer: &'a mut W,
    pub path: &'a Path,
}

#[derive(Clone, Copy)]
pub struct Layout {
    /// Input bytes per chunk.
    pub read_size: usize,
    /// Trailing input bytes that are never transformed and are returned instead.
    pub holdback: usize,
    /// Extra room a transform may grow a chunk into.
    pub spare: usize,
    pub workers: usize,
}

impl Layout {
    pub fn parallel(read_size: usize, spare: usize) -> Self {
        Self {
            read_size,
            holdback: 0,
            spare,
            workers: thread::available_parallelism().map_or(1, NonZero::get),
        }
    }

    pub fn sequential(read_size: usize, holdback: usize) -> Self {
        Self {
            read_size,
            holdback,
            spare: 0,
            workers: 1,
        }
    }
}

/// `length` input bytes at the start of the buffer. Exactly one block, possibly empty, is last.
#[derive(Clone, Copy)]
pub struct Block {
    pub index: u64,
    pub length: usize,
    pub last: bool,
}

struct Chunk {
    buffer: Vec<u8>,
    block: Block,
    output: usize,
}

/// Reads chunks on one thread, transforms them on `layout.workers` threads, and writes them in
/// order on the caller's thread. `transform` returns the output length; `on_written` receives
/// each block's input length.
pub fn run<R, W>(
    source: Source<'_, R>,
    sink: Sink<'_, W>,
    layout: Layout,
    transform: impl Fn(&mut [u8], Block) -> Result<usize> + Sync,
    mut on_written: impl FnMut(usize),
) -> Result<Vec<u8>>
where
    R: Read + Send,
    W: Write,
{
    let buffers = layout.workers * 2 + 2;
    let (empty_sender, empty_receiver) = sync_channel(buffers);
    let (read_sender, read_receiver) = sync_channel::<Chunk>(buffers);
    let (done_sender, done_receiver) = sync_channel::<Result<Chunk>>(buffers);
    for _ in 0..buffers {
        empty_sender
            .send(vec![
                0_u8;
                layout.read_size + layout.holdback + layout.spare
            ])
            .expect("receiver is alive");
    }
    let read_receiver = Arc::new(Mutex::new(read_receiver));

    thread::scope(|scope| {
        let reader = scope.spawn(move || read_chunks(source, layout, empty_receiver, read_sender));
        for _ in 0..layout.workers {
            let read_receiver = Arc::clone(&read_receiver);
            let done_sender = done_sender.clone();
            let transform = &transform;
            scope.spawn(move || {
                loop {
                    let next = read_receiver.lock().expect("reader lock").recv();
                    let Ok(mut chunk) = next else { break };
                    let result = transform(&mut chunk.buffer, chunk.block).map(|output| {
                        chunk.output = output;
                        chunk
                    });
                    let failed = result.is_err();
                    if done_sender.send(result).is_err() || failed {
                        break;
                    }
                }
            });
        }
        drop(read_receiver);
        drop(done_sender);

        let written = write_in_order(sink, done_receiver, empty_sender, &mut on_written);
        let remainder = reader.join().expect("reader thread panicked");
        written?;
        remainder
    })
}

fn read_chunks<R: Read>(
    source: Source<'_, R>,
    layout: Layout,
    empty: Receiver<Vec<u8>>,
    full: SyncSender<Chunk>,
) -> Result<Vec<u8>> {
    let mut carry = Vec::with_capacity(layout.holdback);
    for index in 0.. {
        let Ok(mut buffer) = empty.recv() else { break };
        buffer[..carry.len()].copy_from_slice(&carry);
        let mut filled = carry.len();
        let mut last = false;
        while filled < layout.read_size + layout.holdback {
            match source
                .reader
                .read(&mut buffer[filled..layout.read_size + layout.holdback])
            {
                Ok(0) => {
                    last = true;
                    break;
                }
                Ok(count) => filled += count,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(AppError::io(source.action, source.path, error)),
            }
        }

        let length = filled.saturating_sub(layout.holdback);
        carry.clear();
        carry.extend_from_slice(&buffer[length..filled]);
        let block = Block {
            index,
            length,
            last,
        };
        let chunk = Chunk {
            buffer,
            block,
            output: 0,
        };
        if full.send(chunk).is_err() || last {
            break;
        }
    }
    Ok(carry)
}

fn write_in_order<W: Write>(
    sink: Sink<'_, W>,
    done: Receiver<Result<Chunk>>,
    empty: SyncSender<Vec<u8>>,
    on_written: &mut impl FnMut(usize),
) -> Result<()> {
    let mut pending = BTreeMap::new();
    let mut next = 0;
    for result in done {
        let chunk = result?;
        pending.insert(chunk.block.index, chunk);
        while let Some(chunk) = pending.remove(&next) {
            sink.writer
                .write_all(&chunk.buffer[..chunk.output])
                .map_err(|error| AppError::io("write the output file", sink.path, error))?;
            on_written(chunk.block.length);
            let _ = empty.send(chunk.buffer);
            next += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use super::*;

    const CHUNK: usize = 1024;

    fn run_on(
        input: &[u8],
        layout: Layout,
        transform: impl Fn(&mut [u8], Block) -> Result<usize> + Sync,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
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
            layout,
            transform,
            |_| {},
        )?;
        Ok((output, remainder))
    }

    fn frame(buffer: &mut [u8], block: Block) -> Result<usize> {
        buffer[block.length..block.length + 8].copy_from_slice(&block.index.to_be_bytes());
        buffer[block.length + 8] = u8::from(block.last);
        Ok(block.length + 9)
    }

    #[test]
    fn parallel_chunks_are_written_in_order_and_only_the_final_block_is_last() {
        for length in [0, 1, CHUNK, CHUNK * 7 + 5, CHUNK * 8] {
            let input: Vec<u8> = (0..length).map(|i| i as u8).collect();
            let mut layout = Layout::parallel(CHUNK, 9);
            layout.workers = 4;
            let (output, remainder) = run_on(&input, layout, frame).unwrap();

            let mut expected = Vec::new();
            let blocks = input.len() / CHUNK + 1;
            for (index, chunk) in input
                .chunks(CHUNK)
                .chain([&[][..]])
                .take(blocks)
                .enumerate()
            {
                expected.extend_from_slice(chunk);
                expected.extend_from_slice(&(index as u64).to_be_bytes());
                expected.push(u8::from(index + 1 == blocks));
            }
            assert_eq!(output, expected, "{length}");
            assert!(remainder.is_empty());
        }
    }

    #[test]
    fn sequential_layout_returns_the_holdback() {
        let input: Vec<u8> = (0..CHUNK * 3 + 123).map(|i| i as u8).collect();
        let (output, remainder) = run_on(&input, Layout::sequential(CHUNK, 16), |buffer, block| {
            buffer[..block.length]
                .iter_mut()
                .for_each(|byte| *byte = !*byte);
            Ok(block.length)
        })
        .unwrap();
        let (body, tail) = input.split_at(input.len() - 16);
        assert_eq!(output, body.iter().map(|byte| !byte).collect::<Vec<_>>());
        assert_eq!(remainder, tail);

        let short = run_on(b"short", Layout::sequential(CHUNK, 16), |_, block| {
            Ok(block.length)
        });
        assert_eq!(short.unwrap(), (Vec::new(), b"short".to_vec()));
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
            Layout::parallel(CHUNK, 0),
            |_, block| {
                if block.index == 5 {
                    Err(AppError::AuthenticationFailed)
                } else {
                    Ok(block.length)
                }
            },
            |_| {},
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
            Layout::parallel(CHUNK, 0),
            |_, block| Ok(block.length),
            |_| {},
        );
        assert!(matches!(result, Err(AppError::Io { .. })));
    }
}
