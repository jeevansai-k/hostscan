//! A remote file that is downloaded piece by piece.
//!
//! The feed is one large zip file. Its directory, at the end, has a checksum
//! for every advisory. Reading that first shows which advisories changed, so
//! that only those parts have to be downloaded.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use ureq::Agent;

use crate::FeedError;

const BLOCK: u64 = 256 << 10;
/// Neighbouring blocks are fetched together, up to this many. Larger requests
/// leave less to do in parallel, and one connection is often slow.
const MAX_RUN: u64 = 8;
/// The directory of a feed with 80,000 advisories takes about this much.
const DIRECTORY_SIZE: u64 = 7 << 20;
const CONNECTIONS: usize = 8;
const ATTEMPTS: u32 = 5;
const MAX_SIZE: u64 = 8 << 30;

/// A sparse local copy of a remote file.
pub(crate) struct Mirror {
    agent: Agent,
    url: String,
    size: u64,
    file: File,
    present: Vec<AtomicBool>,
}

impl Mirror {
    /// Asks for the size of the file and pins its current version. For servers
    /// that keep old versions.
    pub(crate) fn open(url: &str, dir: &Path) -> Result<Self, FeedError> {
        Self::new(url, dir, true)
    }

    /// For a file that never changes, because its name contains a date.
    pub(crate) fn open_dated(url: &str, dir: &Path) -> Result<Self, FeedError> {
        Self::new(url, dir, false)
    }

    fn new(url: &str, dir: &Path, pin: bool) -> Result<Self, FeedError> {
        let agent: Agent = Agent::config_builder()
            .https_only(true)
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            .timeout_recv_body(Some(Duration::from_secs(300)))
            .user_agent("hostscan-db")
            .build()
            .into();
        let response = agent
            .head(url)
            .call()
            .map_err(|e| FeedError::Download(e.to_string()))?;
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
        };
        let size = header("content-length")
            .and_then(|text| text.parse().ok())
            .unwrap_or(0);
        if size == 0 || size > MAX_SIZE {
            return Err(FeedError::Download(format!(
                "unexpected size of {size} bytes"
            )));
        }
        // The feed is replaced several times a day. Without this, parts of two
        // versions could be mixed.
        let url = if pin {
            let generation = header("x-goog-generation")
                .filter(|text| text.bytes().all(|c| c.is_ascii_digit()))
                .ok_or_else(|| {
                    FeedError::Download("the server did not name a version".to_owned())
                })?;
            format!("{url}?generation={generation}")
        } else {
            url.to_owned()
        };
        let file = tempfile::tempfile_in(dir)?;
        file.set_len(size)?;
        let blocks = size.div_ceil(BLOCK);
        Ok(Self {
            url,
            agent,
            size,
            file,
            present: (0..blocks).map(|_| AtomicBool::new(false)).collect(),
        })
    }

    /// Downloads the end of the file, where a zip file keeps its directory.
    pub(crate) fn fetch_directory(
        &self,
        progress: &(dyn Fn(&str) + Sync),
    ) -> Result<(), FeedError> {
        let start = self.size.saturating_sub(DIRECTORY_SIZE);
        self.fetch(std::iter::once(start..self.size), progress)
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn reader(&self) -> Reader<'_> {
        Reader {
            mirror: self,
            position: 0,
        }
    }

    /// Downloads every block that overlaps one of `ranges`.
    pub(crate) fn fetch(
        &self,
        ranges: impl Iterator<Item = Range<u64>>,
        progress: &(dyn Fn(&str) + Sync),
    ) -> Result<(), FeedError> {
        let runs = self.missing_runs(ranges);
        let total: u64 = runs.iter().map(|run| (run.end - run.start) * BLOCK).sum();
        if total == 0 {
            return Ok(());
        }
        progress(&format!("downloading {} MB", total.div_ceil(1_000_000)));
        let (next, done) = (AtomicUsize::new(0), AtomicU64::new(0));
        let failure = Mutex::new(None);
        thread::scope(|scope| {
            for _ in 0..CONNECTIONS {
                scope.spawn(|| {
                    while let Some(run) = runs.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if let Err(error) = self.fetch_run(run) {
                            if let Ok(mut failure) = failure.lock() {
                                *failure = Some(error);
                            }
                            // Stop the other connections too.
                            next.store(runs.len(), Ordering::Relaxed);
                            return;
                        }
                        let bytes = (run.end - run.start) * BLOCK;
                        let before = done.fetch_add(bytes, Ordering::Relaxed);
                        let tenth = |n: u64| n * 10 / total;
                        let worth_showing = total > 100_000_000;
                        if worth_showing && tenth(before + bytes) > tenth(before) {
                            progress(&format!("  {}%", tenth(before + bytes) * 10));
                        }
                    }
                });
            }
        });
        match failure.into_inner() {
            Ok(None) => Ok(()),
            Ok(Some(error)) => Err(FeedError::Download(error.to_string())),
            Err(_) => Err(FeedError::Download("a download thread failed".to_owned())),
        }
    }

    /// Groups the missing blocks into runs of neighbours.
    fn missing_runs(&self, ranges: impl Iterator<Item = Range<u64>>) -> Vec<Range<u64>> {
        let mut blocks: Vec<u64> = ranges
            .filter(|range| range.start < range.end)
            .flat_map(|range| range.start / BLOCK..range.end.div_ceil(BLOCK))
            .filter(|block| !self.has(*block))
            .collect();
        blocks.sort_unstable();
        blocks.dedup();
        let mut runs: Vec<Range<u64>> = Vec::new();
        for block in blocks {
            match runs.last_mut() {
                Some(run) if run.end == block && run.end - run.start < MAX_RUN => run.end += 1,
                _ => runs.push(block..block + 1),
            }
        }
        runs
    }

    /// Blocks beyond the end count as present.
    fn has(&self, block: u64) -> bool {
        let index = usize::try_from(block).unwrap_or(usize::MAX);
        self.present
            .get(index)
            .is_none_or(|present| present.load(Ordering::Acquire))
    }

    fn fetch_run(&self, run: &Range<u64>) -> io::Result<()> {
        let mut attempt = 1;
        loop {
            match self.try_fetch(run) {
                Ok(()) => return Ok(()),
                Err(error) if attempt == ATTEMPTS => return Err(error),
                Err(_) => thread::sleep(Duration::from_secs(1 << attempt)),
            }
            attempt += 1;
        }
    }

    fn try_fetch(&self, run: &Range<u64>) -> io::Result<()> {
        let (start, end) = (run.start * BLOCK, (run.end * BLOCK).min(self.size));
        let mut response = self
            .agent
            .get(&self.url)
            .header("Range", format!("bytes={start}-{}", end - 1))
            .call()
            .map_err(io::Error::other)?;
        // Any other status means the body is not the part we asked for.
        if response.status() != 206 {
            return Err(io::Error::other(format!(
                "unexpected status {}",
                response.status()
            )));
        }
        let body = response
            .body_mut()
            .with_config()
            .limit(end - start + 1)
            .read_to_vec()
            .map_err(io::Error::other)?;
        if body.len() as u64 != end - start {
            return Err(io::Error::other(format!(
                "got {} of {} bytes",
                body.len(),
                end - start
            )));
        }
        self.file.write_all_at(&body, start)?;
        for block in run.clone() {
            if let Some(present) = usize::try_from(block)
                .ok()
                .and_then(|i| self.present.get(i))
            {
                present.store(true, Ordering::Release);
            }
        }
        Ok(())
    }
}

/// Reads from the mirror and downloads missing blocks on the way.
pub(crate) struct Reader<'a> {
    mirror: &'a Mirror,
    position: u64,
}

impl Read for Reader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left_in_file = self.mirror.size.saturating_sub(self.position);
        let left_in_block = BLOCK - self.position % BLOCK;
        let wanted = left_in_file.min(left_in_block);
        let length = usize::try_from(wanted)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        if length == 0 {
            return Ok(0);
        }
        let block = self.position / BLOCK;
        if !self.mirror.has(block) {
            // Reading usually continues, so get some more.
            let mut end = block + 1;
            while end - block < MAX_RUN && !self.mirror.has(end) {
                end += 1;
            }
            self.mirror.fetch_run(&(block..end))?;
        }
        let target = buffer.get_mut(..length).unwrap_or_default();
        let count = self.mirror.file.read_at(target, self.position)?;
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for Reader<'_> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let position = match target {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(offset) => self.mirror.size.checked_add_signed(offset),
            SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
        };
        self.position = position.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}
