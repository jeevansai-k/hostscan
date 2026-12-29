//! Red Hat's VEX files: one large archive for each day, and a list that says
//! when each file last changed.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use hs_vulndb::FeedFile;
use ureq::Agent;

use crate::mirror::Mirror;
use crate::{FeedError, MAX_FILE_SIZE, MAX_FILES, Sink, Source, parse_vex, threads};

const BASE: &str = "https://security.access.redhat.com/data/csaf/v2/vex";
/// Beyond this number of files, the archive is faster.
const MAX_SINGLE_FILES: usize = 3_000;
const CONNECTIONS: usize = 8;
const ATTEMPTS: u32 = 4;

enum Location {
    /// An archive, for machines without internet access.
    Local(PathBuf),
    Online {
        agent: Agent,
        dir: PathBuf,
        archive: OnceLock<(String, Mirror)>,
    },
}

pub(crate) struct VexFeed {
    location: Location,
    files: Vec<FeedFile>,
    /// For each file, its path below the base address, and when it changed.
    paths: Vec<(String, String)>,
}

/// `2024/cve-2024-6119.json` holds the advisory `REDHAT-CVE-2024-6119`.
fn advisory_file(path: &str) -> Option<String> {
    let name = path.rsplit('/').next()?.strip_suffix(".json")?;
    name.starts_with("cve-")
        .then(|| format!("REDHAT-{}.json", name.to_uppercase()))
}

/// The list has no checksums. A new time means new content.
fn fingerprint(time: &str) -> u32 {
    // FNV-1a
    time.bytes().fold(0x811c_9dc5, |hash, c| {
        (hash ^ u32::from(c)).wrapping_mul(0x0100_0193)
    })
}

impl VexFeed {
    pub(crate) fn from_archive(path: &Path) -> Result<Self, FeedError> {
        let mut feed = Self {
            location: Location::Local(path.to_owned()),
            files: Vec::new(),
            paths: Vec::new(),
        };
        let mut archive = tar::Archive::new(zstd::Decoder::new(File::open(path)?)?);
        for entry in archive.entries()? {
            let path = entry?.path()?.display().to_string();
            feed.push(&path, "");
        }
        Ok(feed)
    }

    pub(crate) fn online(dir: &Path) -> Result<Self, FeedError> {
        let agent: Agent = Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent("hostscan-db")
            .build()
            .into();
        let list = fetch(&agent, "changes.csv")?;
        let mut feed = Self {
            location: Location::Online {
                agent,
                dir: dir.to_owned(),
                archive: OnceLock::new(),
            },
            files: Vec::new(),
            paths: Vec::new(),
        };
        // Each line has a path and a time, both in quotes.
        for line in String::from_utf8_lossy(&list).lines() {
            let mut fields = line.split(',').map(|field| field.trim().trim_matches('"'));
            match (fields.next(), fields.next()) {
                (Some(path), Some(time)) if path.ends_with(".json") => feed.push(path, time),
                _ => return Err(FeedError::Invalid(format!("unexpected line {line:?}"))),
            }
        }
        Ok(feed)
    }

    fn push(&mut self, path: &str, time: &str) {
        if let Some(name) = advisory_file(path)
            && self.files.len() <= MAX_FILES
        {
            self.files.push(FeedFile {
                name,
                crc32: fingerprint(time),
                size: 0,
            });
            self.paths.push((path.to_owned(), time.to_owned()));
        }
    }

    /// Reads the files with these positions one by one.
    fn read_single(&self, agent: &Agent, wanted: &[usize], sink: &Sink) -> Result<(), FeedError> {
        let next = AtomicUsize::new(0);
        let work = || -> Result<(), FeedError> {
            while let Some(index) = wanted.get(next.fetch_add(1, Ordering::Relaxed)) {
                let Some((file, (path, _))) = self.files.get(*index).zip(self.paths.get(*index))
                else {
                    continue;
                };
                let content = fetch(agent, path)?;
                if !sink.add(&file.name, parse_vex(&content)) {
                    break;
                }
            }
            Ok(())
        };
        run_all(CONNECTIONS, work)
    }

    /// Reads an archive from start to end. `is_wanted` decides by path.
    fn read_archive(
        archive: impl Read + Send,
        is_wanted: &(dyn Fn(&str) -> bool + Sync),
        sink: &Sink,
    ) -> Result<(), FeedError> {
        let mut archive = tar::Archive::new(zstd::Decoder::new(archive)?);
        let (sender, receiver) = mpsc::sync_channel::<(String, Vec<u8>)>(threads() * 2);
        let receiver = Mutex::new(receiver);
        thread::scope(|scope| {
            let parse = || {
                loop {
                    let received = receiver.lock().map(|receiver| receiver.recv());
                    let Ok(Ok((name, content))) = received else {
                        break;
                    };
                    if !sink.add(&name, parse_vex(&content)) {
                        break;
                    }
                }
            };
            for _ in 0..threads() {
                scope.spawn(parse);
            }
            for entry in archive.entries()? {
                let entry = entry?;
                let path = entry.path()?.display().to_string();
                let Some(name) = advisory_file(&path).filter(|_| is_wanted(&path)) else {
                    continue;
                };
                if entry.size() > MAX_FILE_SIZE {
                    return Err(FeedError::Invalid(format!("{path} is too large")));
                }
                let mut content = Vec::new();
                entry.take(MAX_FILE_SIZE).read_to_end(&mut content)?;
                if sender.send((name, content)).is_err() {
                    break;
                }
            }
            drop(sender);
            Ok(())
        })
    }
}

/// Runs the same work in several threads.
fn run_all(count: usize, work: impl Fn() -> Result<(), FeedError> + Sync) -> Result<(), FeedError> {
    thread::scope(|scope| {
        let workers: Vec<_> = (0..count).map(|_| scope.spawn(&work)).collect();
        workers.into_iter().try_for_each(|worker| {
            worker
                .join()
                .unwrap_or_else(|_| Err(FeedError::Invalid("a worker failed".into())))
        })
    })
}

fn fetch(agent: &Agent, path: &str) -> Result<Vec<u8>, FeedError> {
    let url = format!("{BASE}/{path}");
    let attempt = || -> Result<Vec<u8>, ureq::Error> {
        agent
            .get(&url)
            .call()?
            .body_mut()
            .with_config()
            .limit(MAX_FILE_SIZE)
            .read_to_vec()
    };
    let mut wait = 1;
    for _ in 1..ATTEMPTS {
        if let Ok(content) = attempt() {
            return Ok(content);
        }
        thread::sleep(Duration::from_secs(wait));
        wait *= 2;
    }
    attempt().map_err(|error| FeedError::Download(format!("{url}: {error}")))
}

impl Source for VexFeed {
    fn url(&self) -> String {
        match &self.location {
            Location::Local(path) => path.display().to_string(),
            Location::Online { .. } => BASE.to_owned(),
        }
    }

    fn files(&self) -> &[FeedFile] {
        &self.files
    }

    fn prepare(
        &self,
        changed: &[usize],
        progress: &(dyn Fn(&str) + Sync),
    ) -> Result<(), FeedError> {
        let Location::Online {
            agent,
            dir,
            archive,
        } = &self.location
        else {
            return Ok(());
        };
        if changed.len() <= MAX_SINGLE_FILES {
            return Ok(());
        }
        let latest = fetch(agent, "archive_latest.txt")?;
        let name = String::from_utf8_lossy(&latest).trim().to_owned();
        // `csaf_vex_2026-12-27.tar.zst`. The date tells what it contains.
        let date = name
            .strip_prefix("csaf_vex_")
            .and_then(|n| n.strip_suffix(".tar.zst"));
        let date =
            date.filter(|d| d.len() == 10 && d.bytes().all(|c| c == b'-' || c.is_ascii_digit()));
        let date =
            date.ok_or_else(|| FeedError::Invalid(format!("unexpected archive {name:?}")))?;
        let mirror = Mirror::open_dated(&format!("{BASE}/{name}"), dir)?;
        mirror.fetch(std::iter::once(0..mirror.size()), progress)?;
        let _ = archive.set((date.to_owned(), mirror));
        Ok(())
    }

    fn read(&self, changed: &[usize], sink: &Sink) -> Result<(), FeedError> {
        match &self.location {
            Location::Local(path) => Self::read_archive(File::open(path)?, &|_| true, sink),
            Location::Online { agent, archive, .. } => {
                let Some((date, mirror)) = archive.get() else {
                    return self.read_single(agent, changed, sink);
                };
                // Files that changed on or after the day of the archive may be
                // newer than their copy in it.
                let is_late = |index: &usize| {
                    self.paths
                        .get(*index)
                        .is_some_and(|(_, time)| time.as_str() >= date.as_str())
                };
                let (late, early): (Vec<usize>, Vec<usize>) =
                    changed.iter().copied().partition(is_late);
                let wanted: std::collections::HashSet<&str> = early
                    .iter()
                    .filter_map(|index| self.paths.get(*index))
                    .map(|(path, _)| path.as_str())
                    .collect();
                let reader = io::BufReader::with_capacity(1 << 20, mirror.reader());
                Self::read_archive(reader, &|path| wanted.contains(path), sink)?;
                self.read_single(agent, &late, sink)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_advisories() {
        let name = |path| advisory_file(path);
        assert_eq!(
            name("2024/cve-2024-6119.json").as_deref(),
            Some("REDHAT-CVE-2024-6119.json")
        );
        for other in ["index.txt", "2024/", "2024/other.json", "2024/cve-1.txt"] {
            assert_eq!(name(other), None, "{other}");
        }
        assert_ne!(
            fingerprint("2026-12-28T17:23:00+00:00"),
            fingerprint("2026-12-28T17:23:01+00:00")
        );
    }
}
