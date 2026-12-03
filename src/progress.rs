use std::{
    io::{self, IsTerminal, Write},
    time::{Duration, Instant},
};

pub struct Progress {
    label: &'static str,
    total: Option<u64>,
    done: u64,
    drawn: Instant,
    terminal: bool,
}

impl Progress {
    pub fn new(label: &'static str, total: Option<u64>) -> Self {
        let progress = Self {
            label,
            total,
            done: 0,
            drawn: Instant::now(),
            terminal: io::stderr().is_terminal(),
        };
        progress.draw();
        progress
    }

    pub fn advance(&mut self, amount: usize) {
        self.done += amount as u64;
        if self.drawn.elapsed() >= Duration::from_millis(200) {
            self.draw();
            self.drawn = Instant::now();
        }
    }

    pub fn finish(self) {
        self.draw();
        eprintln!();
    }

    fn draw(&self) {
        let mut stderr = io::stderr().lock();
        let percent = |total: u64| u128::from(self.done.min(total)) * 100 / u128::from(total);
        if self.terminal {
            let (state, value) = match self.total {
                None => (4, 0),
                Some(0) => (1, 0),
                Some(total) => (1, percent(total)),
            };
            let _ = write!(stderr, "\x1b]9;4;{state};{value}\x07");
        }
        let _ = match self.total {
            Some(total) if total > 0 => write!(
                stderr,
                "\r{}: {}/{total} bytes ({:.1}%)",
                self.label,
                self.done,
                self.done as f64 * 100.0 / total as f64
            ),
            _ => write!(stderr, "\r{}: {} bytes", self.label, self.done),
        };
        let _ = stderr.flush();
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.terminal {
            let _ = write!(io::stderr(), "\x1b]9;4;0;0\x07");
        }
    }
}
