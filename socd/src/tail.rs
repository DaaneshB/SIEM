//! Log tailing.
//!
//! Polls rather than using inotify, for the same reason both Python
//! dashboards do: identical behaviour on Linux, macOS and Windows, and it
//! survives rotation without a platform-specific watcher.
//!
//! Starts at end-of-file by default. `soc-ingest backfill` exists for history
//! and is idempotent, so replaying the whole file here would be a slower way
//! to insert rows that are already present.

use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::Result;

pub struct Tailer {
    path: PathBuf,
    position: Option<u64>,
    poll: Duration,
    from_start: bool,
}

impl Tailer {
    pub fn new(path: &Path, poll_ms: u64, from_start: bool) -> Self {
        Self {
            path: path.to_path_buf(),
            position: None,
            poll: Duration::from_millis(poll_ms),
            from_start,
        }
    }

    /// Call `sink` for each new line, forever.
    pub fn follow<F>(&mut self, mut sink: F) -> Result<()>
    where
        F: FnMut(&str),
    {
        loop {
            let size = match std::fs::metadata(&self.path) {
                Ok(meta) => meta.len(),
                // The file may not exist yet -- the collector is allowed to
                // start before the sensor does.
                Err(_) => {
                    thread::sleep(self.poll);
                    continue;
                }
            };

            let position = *self
                .position
                .get_or_insert(if self.from_start { 0 } else { size });

            // Shrunk: rotated or truncated. Rewind rather than seeking past
            // the end of a fresh file and going silent forever.
            if size < position {
                self.position = Some(0);
                continue;
            }
            if size > position {
                let mut file = File::open(&self.path)?;
                file.seek(SeekFrom::Start(position))?;
                let mut reader = BufReader::new(file);
                let mut consumed = position;
                let mut line = String::new();
                loop {
                    line.clear();
                    let read = reader.read_line(&mut line)?;
                    if read == 0 {
                        break;
                    }
                    // A final line without a trailing newline is a partial
                    // write. Leave the position before it so it is re-read
                    // whole rather than parsed in two halves.
                    if !line.ends_with('\n') {
                        break;
                    }
                    consumed += read as u64;
                    sink(line.trim_end_matches(['\n', '\r']));
                }
                self.position = Some(consumed);
            }
            thread::sleep(self.poll);
        }
    }
}
