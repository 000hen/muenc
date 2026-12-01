use std::{
    io::{Read, Write},
    num::NonZero,
    path::Path,
    sync::{
        Mutex,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread,
};

use crate::{AppError, Result, progress::Progress};

struct Slot {
    chunk: Vec<u8>,
    result: Vec<u8>,
}

struct Job {
    index: u64,
    last: bool,
    slot: Slot,
    reply: SyncSender<Result<Slot>>,
}

pub(crate) fn run(
    input: &mut dyn Read,
    input_path: &Path,
    chunk_size: usize,
    output: &mut (dyn Write + Send),
    output_path: &Path,
    progress: &mut Progress,
    transform: impl Fn(u64, bool, &[u8], &mut Vec<u8>) -> Result<()> + Sync,
) -> Result<()> {
    let workers = thread::available_parallelism().map_or(1, NonZero::get);
    let slots = workers + 2;
    let (free_sender, free_receiver) = sync_channel(slots);
    for _ in 0..slots {
        free_sender
            .send(Slot {
                chunk: Vec::with_capacity(chunk_size),
                result: Vec::new(),
            })
            .expect("receiver is alive");
    }
    let (job_sender, job_receiver) = sync_channel::<Job>(slots);
    let job_receiver = Mutex::new(job_receiver);
    let (reply_sender, reply_receiver) = sync_channel::<Receiver<Result<Slot>>>(slots);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let next = job_receiver.lock().expect("job lock").recv();
                    let Ok(mut job) = next else { break };
                    let outcome =
                        transform(job.index, job.last, &job.slot.chunk, &mut job.slot.result);
                    let _ = job.reply.send(outcome.map(|()| job.slot));
                }
            });
        }
        let writer = scope.spawn(move || -> Result<()> {
            for reply in reply_receiver {
                let slot = reply.recv().expect("worker replies")?;
                output
                    .write_all(&slot.result)
                    .map_err(|error| AppError::io("write the output file", output_path, error))?;
                progress.advance(slot.chunk.len());
                let _ = free_sender.send(slot);
            }
            Ok(())
        });

        let read = read_chunks(
            input,
            input_path,
            chunk_size,
            free_receiver,
            job_sender,
            reply_sender,
        );
        let written = writer.join().expect("writer thread panicked");
        written.and(read)
    })
}

fn read_chunks(
    input: &mut dyn Read,
    input_path: &Path,
    chunk_size: usize,
    free_slots: Receiver<Slot>,
    jobs: SyncSender<Job>,
    replies_in_order: SyncSender<Receiver<Result<Slot>>>,
) -> Result<()> {
    for index in 0.. {
        let Ok(mut slot) = free_slots.recv() else {
            break;
        };
        slot.chunk.clear();
        Read::take(&mut *input, chunk_size as u64)
            .read_to_end(&mut slot.chunk)
            .map_err(|error| AppError::io("read the input file", input_path, error))?;
        let last = slot.chunk.len() < chunk_size;
        let (reply, reply_receiver) = sync_channel(1);
        let job = Job {
            index,
            last,
            slot,
            reply,
        };
        if replies_in_order.send(reply_receiver).is_err() || jobs.send(job).is_err() || last {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_are_written_in_order_and_only_the_first_short_chunk_is_last() {
        const CHUNK: usize = 4;
        let slots = thread::available_parallelism().map_or(1, NonZero::get) + 2;
        for length in [
            0,
            3,
            CHUNK,
            CHUNK * slots,
            CHUNK * slots + 1,
            CHUNK * slots * 3 + 3,
        ] {
            let input: Vec<u8> = (0..length).map(|i| i as u8).collect();
            let mut output = Vec::new();
            run(
                &mut input.as_slice(),
                Path::new("input"),
                CHUNK,
                &mut output,
                Path::new("output"),
                &mut Progress::new("Testing", None),
                |index, last, chunk, framed| {
                    framed.clear();
                    framed.extend_from_slice(chunk);
                    framed.extend_from_slice(&index.to_be_bytes());
                    framed.push(u8::from(last));
                    Ok(())
                },
            )
            .unwrap();

            let chunk_count = length / CHUNK + 1;
            let mut expected = Vec::new();
            for index in 0..chunk_count {
                let start = index * CHUNK;
                expected.extend_from_slice(&input[start..length.min(start + CHUNK)]);
                expected.extend_from_slice(&(index as u64).to_be_bytes());
                expected.push(u8::from(index + 1 == chunk_count));
            }
            assert_eq!(output, expected, "{length}");
        }
    }

    #[test]
    fn transform_errors_stop_an_endless_input() {
        let result = run(
            &mut std::io::repeat(0),
            Path::new("input"),
            4,
            &mut Vec::new(),
            Path::new("output"),
            &mut Progress::new("Testing", None),
            |index, _, _, _| match index {
                100 => Err(AppError::AuthenticationFailed),
                _ => Ok(()),
            },
        );
        assert!(matches!(result, Err(AppError::AuthenticationFailed)));
    }

    #[test]
    fn write_errors_stop_an_endless_input() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let result = run(
            &mut std::io::repeat(0),
            Path::new("input"),
            4,
            &mut Broken,
            Path::new("output"),
            &mut Progress::new("Testing", None),
            |_, _, chunk, result| {
                result.clear();
                result.extend_from_slice(chunk);
                Ok(())
            },
        );
        assert!(matches!(
            result,
            Err(AppError::Io {
                action: "write the output file",
                ..
            })
        ));
    }

    #[test]
    fn read_errors_are_reported_after_pending_chunks_drain() {
        struct Unplugged;
        impl Read for Unplugged {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("unplugged"))
            }
        }

        let mut output = Vec::new();
        let result = run(
            &mut [7_u8; 10].chain(Unplugged),
            Path::new("input"),
            4,
            &mut output,
            Path::new("output"),
            &mut Progress::new("Testing", None),
            |_, _, chunk, result| {
                result.clear();
                result.extend_from_slice(chunk);
                Ok(())
            },
        );
        assert!(matches!(
            result,
            Err(AppError::Io {
                action: "read the input file",
                ..
            })
        ));
        assert_eq!(output, [7; 8]);
    }
}
