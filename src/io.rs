use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::error::{AppError, Result, io_error};

pub fn is_stdio(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|value| value == "-" || value.eq_ignore_ascii_case("stdio"))
}

pub struct Input {
    pub reader: Box<dyn Read>,
    pub size: Option<u64>,
}

pub fn open_input(path: &Path) -> Result<Input> {
    if is_stdio(path) {
        return Ok(Input {
            reader: Box::new(io::stdin().lock()),
            size: None,
        });
    }
    let file = File::open(path).map_err(io_error("open the input file", path))?;
    let size = file
        .metadata()
        .map_err(io_error("read input-file metadata", path))?
        .len();
    Ok(Input {
        reader: Box::new(file),
        size: Some(size),
    })
}

/// A private temporary file that replaces the destination, or is copied to stdout, only on commit.
pub struct Output {
    destination: PathBuf,
    temporary: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl Output {
    pub fn new(destination: &Path) -> Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let stdout = is_stdio(destination);
        let (directory, stem) = match stdout {
            true => (env::temp_dir(), "muenc-stdout"),
            false => (
                destination.parent().unwrap_or(Path::new(".")).to_path_buf(),
                destination
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("muenc-output"),
            ),
        };
        for _ in 0..100 {
            let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
            let temporary =
                directory.join(format!(".{stem}.{}.{sequence}.tmp", std::process::id()));
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            #[cfg(windows)]
            if stdout {
                std::os::windows::fs::OpenOptionsExt::attributes(&mut options, 0x100);
            }
            match options.open(&temporary) {
                Ok(file) => {
                    return Ok(Self {
                        destination: destination.to_path_buf(),
                        temporary,
                        file: Some(file),
                        committed: false,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(AppError::io(
                        "create a temporary output file",
                        temporary,
                        error,
                    ));
                }
            }
        }
        Err(AppError::io(
            "create a unique temporary output file",
            directory,
            io::Error::new(io::ErrorKind::AlreadyExists, "too many collisions"),
        ))
    }

    pub fn with(destination: &Path, bytes: &[u8]) -> Result<Self> {
        let mut output = Self::new(destination)?;
        output.write(bytes)?;
        Ok(output)
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let file = self.file.as_mut().expect("output is open until commit");
        file.write_all(bytes)
            .map_err(io_error("write the output file", &self.destination))
    }

    pub fn commit(mut self) -> Result<()> {
        let file = self.file.take().expect("output is open until commit");
        if is_stdio(&self.destination) {
            drop(file);
            let mut file =
                File::open(&self.temporary).map_err(io_error("reopen output", &self.temporary))?;
            let mut stdout = io::stdout().lock();
            io::copy(&mut file, &mut stdout)
                .and_then(|_| stdout.flush())
                .map_err(io_error("write output to stdout", Path::new("<stdout>")))?;
        } else {
            file.sync_all()
                .map_err(io_error("synchronize the output file", &self.temporary))?;
            drop(file);
            fs::rename(&self.temporary, &self.destination)
                .map_err(io_error("publish the output file", &self.destination))?;
            self.committed = true;
        }
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.committed {
            self.file.take();
            let _ = fs::remove_file(&self.temporary);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compatibility::TestDirectory;

    #[test]
    fn output_is_private_and_invisible_until_commit() {
        let directory = TestDirectory::new();
        let destination = directory.path("result");
        fs::write(&destination, b"known good").unwrap();
        drop(Output::with(&destination, b"partial").unwrap());
        assert_eq!(fs::read(&destination).unwrap(), b"known good");
        let output = Output::with(&destination, b"complete").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&output.temporary)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        output.commit().unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"complete");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
        let spool = Output::with(Path::new("-"), b"unauthenticated").unwrap();
        let temporary = spool.temporary.clone();
        drop(spool);
        assert!(!temporary.exists());
    }
}
