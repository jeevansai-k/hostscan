//! Downloads advisory feeds and builds the database. The only crate with
//! network access.

mod bundle;
mod kernel;
mod mirror;
mod osv;
mod signals;
mod vex;
mod vex_feed;
mod zip_feed;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use hs_types::Advisory;
use hs_vulndb::{Db, DbError, FeedFile, Meta, Writer};
use tempfile::NamedTempFile;

pub use bundle::{export_bundle, import_bundle};
pub use kernel::build_kernel;
pub use osv::parse as parse_osv;
pub use signals::{SignalFiles, update_signals};
pub use vex::parse_vex;

const MAX_FILES: usize = 1_000_000;
/// Red Hat has single files of more than 200 MB.
const MAX_FILE_SIZE: u64 = 512 << 20;
const MAX_TOTAL_SIZE: u64 = 256 << 30;
/// Give up if more than one file in this many is unusable.
const MAX_SKIPPED_SHARE: usize = 100;
/// Give up if an update would lose more than one advisory in this many.
const MAX_LOST_SHARE: u64 = 10;

/// Why a record is not in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skipped {
    /// Withdrawn, or about something the scanner does not look at.
    NotRelevant,
    /// The record could not be understood. Losing it could hide a
    /// vulnerability, so this is reported.
    Invalid(String),
}

/// A distribution whose advisories can be downloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feed {
    /// Debian.
    Debian,
    /// Ubuntu.
    Ubuntu,
    /// Red Hat Enterprise Linux.
    RedHat,
    /// Rocky Linux.
    Rocky,
    /// AlmaLinux.
    AlmaLinux,
    /// Alpine.
    Alpine,
}

impl Feed {
    /// All feeds.
    pub const ALL: [Self; 6] = [
        Self::Debian,
        Self::Ubuntu,
        Self::RedHat,
        Self::Rocky,
        Self::AlmaLinux,
        Self::Alpine,
    ];

    /// Name of the distribution, as its feed spells it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Debian => "Debian",
            Self::Ubuntu => "Ubuntu",
            Self::RedHat => "Red Hat",
            Self::Rocky => "Rocky Linux",
            Self::AlmaLinux => "AlmaLinux",
            Self::Alpine => "Alpine",
        }
    }

    /// File name of the database.
    #[must_use]
    pub fn file_name(self) -> String {
        format!(
            "{}.db",
            hs_vulndb::feed_name(self.name()).unwrap_or_default()
        )
    }
}

/// An update failed. The previous database is still in place.
#[derive(Debug)]
pub enum FeedError {
    /// The feed could not be downloaded.
    Download(String),
    /// A file could not be read or written.
    Io(io::Error),
    /// The feed is damaged or looks wrong.
    Invalid(String),
    /// The database could not be written.
    Database(DbError),
}

impl fmt::Display for FeedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Download(error) => write!(f, "download failed: {error}"),
            Self::Io(error) => error.fmt(f),
            Self::Invalid(reason) => write!(f, "rejected: {reason}"),
            Self::Database(error) => write!(f, "cannot write the database: {error}"),
        }
    }
}

impl std::error::Error for FeedError {}

impl From<io::Error> for FeedError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<DbError> for FeedError {
    fn from(error: DbError) -> Self {
        Self::Database(error)
    }
}

/// How to update.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Read this file instead of downloading the feed.
    pub dump: Option<PathBuf>,
    /// Rebuild from scratch instead of applying changes.
    pub full: bool,
}

/// What an update did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// Files that were new or different.
    pub changed: usize,
    /// Files that are gone.
    pub removed: usize,
    /// Advisories in the database now.
    pub advisories: u64,
    /// Files that could not be used, with the reason. Only the first few.
    pub problems: Vec<String>,
}

/// Where records come from.
trait Source: Sync {
    /// For the report.
    fn url(&self) -> String;

    /// Everything the feed holds, in a fixed order.
    fn files(&self) -> &[FeedFile];

    /// Fetches what is needed to read the files with these positions.
    fn prepare(&self, changed: &[usize], progress: &(dyn Fn(&str) + Sync))
    -> Result<(), FeedError>;

    /// Parses those files, using several threads, and hands over the results.
    fn read(&self, changed: &[usize], sink: &Sink) -> Result<(), FeedError>;
}

/// Takes parsed records from any thread.
#[derive(Clone)]
struct Sink {
    advisories: mpsc::SyncSender<Result<Advisory, FeedError>>,
    problems: mpsc::Sender<String>,
}

impl Sink {
    /// Returns whether more records are wanted.
    fn add(&self, name: &str, record: Result<Advisory, Skipped>) -> bool {
        match record {
            Ok(advisory) => self.advisories.send(Ok(advisory)).is_ok(),
            Err(Skipped::NotRelevant) => true,
            Err(Skipped::Invalid(reason)) => {
                self.problems.send(format!("{name}: {reason}")).is_ok()
            }
        }
    }
}

fn threads() -> usize {
    thread::available_parallelism().map_or(1, |n| n.get().min(8))
}

/// Brings the database for `feed` in `dir` up to date. Reports progress
/// through `progress`.
///
/// # Errors
///
/// Returns an error if the feed cannot be downloaded or looks wrong. The
/// previous database is kept in that case.
pub fn update(
    feed: Feed,
    dir: &Path,
    options: &Options,
    progress: &(dyn Fn(&str) + Sync),
) -> Result<Summary, FeedError> {
    fs::create_dir_all(dir)?;
    let checked_at = now();
    let source: Box<dyn Source> = match (feed, &options.dump) {
        (Feed::RedHat, Some(path)) => Box::new(vex_feed::VexFeed::from_archive(path)?),
        (Feed::RedHat, None) => Box::new(vex_feed::VexFeed::online(dir)?),
        (_, Some(path)) => Box::new(zip_feed::ZipFeed::from_file(path)?),
        (_, None) => Box::new(zip_feed::ZipFeed::online(feed, dir, progress)?),
    };
    apply(feed, dir, options, source.as_ref(), checked_at, progress)
}

fn apply(
    feed: Feed,
    dir: &Path,
    options: &Options,
    source: &dyn Source,
    checked_at: u64,
    progress: &(dyn Fn(&str) + Sync),
) -> Result<Summary, FeedError> {
    let target = dir.join(feed.file_name());
    // An unreadable database is rebuilt, so a damaged file repairs itself.
    let previous = if options.full {
        None
    } else {
        Db::open(&target).ok()
    };
    let (known, before) = match &previous {
        Some(db) => (db.feed_files()?, db.advisory_count()?),
        None => (Vec::new(), 0),
    };
    drop(previous);

    let old: HashMap<&str, &FeedFile> = known.iter().map(|f| (f.name.as_str(), f)).collect();
    let files = source.files();
    if files.len() > MAX_FILES {
        return Err(FeedError::Invalid(format!("{} files", files.len())));
    }
    let changed: Vec<usize> = files
        .iter()
        .enumerate()
        .filter(|(_, file)| old.get(file.name.as_str()) != Some(file))
        .map(|(index, _)| index)
        .collect();
    let current: HashSet<&str> = files.iter().map(|file| file.name.as_str()).collect();
    let removed: Vec<&str> = old
        .keys()
        .copied()
        .filter(|name| !current.contains(name))
        .collect();
    progress(&format!(
        "{}: {} files, {} changed, {} removed",
        feed.name(),
        files.len(),
        changed.len(),
        removed.len()
    ));
    source.prepare(&changed, progress)?;

    let new = NamedTempFile::new_in(dir)?;
    let mut writer = if old.is_empty() {
        Writer::create(new.path())?
    } else {
        fs::copy(&target, new.path())?;
        Writer::open(new.path())?
    };
    let stale: Vec<String> = changed
        .iter()
        .filter_map(|index| files.get(*index))
        .map(|file| file.name.as_str())
        .chain(removed.iter().copied())
        .filter(|name| old.contains_key(name))
        .map(|name| name.trim_end_matches(".json").to_owned())
        .collect();
    let skipped = load(source, &changed, &stale, &mut writer)?;
    if skipped.len() * MAX_SKIPPED_SHARE > files.len().max(MAX_SKIPPED_SHARE) {
        let example = skipped.first().map_or("", String::as_str);
        return Err(FeedError::Invalid(format!(
            "{} files are unusable, for example {example}",
            skipped.len()
        )));
    }

    // Skipped files are not recorded, so that the next update tries them again.
    let failed: HashSet<&str> = skipped
        .iter()
        .filter_map(|p| p.split_once(": "))
        .map(|(name, _)| name)
        .collect();
    let files: Vec<FeedFile> = files
        .iter()
        .filter(|file| !failed.contains(file.name.as_str()))
        .cloned()
        .collect();
    let meta = Meta {
        source: feed.name().to_owned(),
        url: source.url(),
        checked_at,
        skipped_files: skipped.len() as u64,
    };
    writer.finish(&meta, &files)?;

    let advisories = Db::open(new.path())?.advisory_count()?;
    if advisories == 0 || advisories < before - before / MAX_LOST_SHARE {
        return Err(FeedError::Invalid(format!(
            "only {advisories} advisories left of {before}"
        )));
    }
    install(new, &target)?;
    Ok(Summary {
        changed: changed.len(),
        removed: removed.len(),
        advisories,
        problems: skipped.into_iter().take(10).collect(),
    })
}

/// Writes records while they are being parsed. Returns a description of each
/// file that could not be used.
fn load(
    source: &dyn Source,
    changed: &[usize],
    stale: &[String],
    writer: &mut Writer,
) -> Result<Vec<String>, FeedError> {
    // Bounded, so that parsed records do not pile up in memory.
    let (advisories, receiver) = mpsc::sync_channel(1024);
    let (problems, problem_receiver) = mpsc::channel();
    let sink = Sink {
        advisories,
        problems,
    };
    let mut failure = None;
    thread::scope(|scope| {
        scope.spawn(move || {
            if let Err(error) = source.read(changed, &sink) {
                let _ = sink.advisories.send(Err(error));
            }
        });
        let records = receiver.into_iter().map_while(|record| match record {
            Ok(advisory) => Some(advisory),
            Err(error) => {
                failure = Some(error);
                None
            }
        });
        writer.apply(stale, records)
    })?;
    match failure {
        Some(error) => Err(error),
        None => Ok(problem_receiver.into_iter().collect()),
    }
}

/// Seconds since 1970.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Puts the new database in place in one step and keeps the previous one.
fn install(new: NamedTempFile, target: &Path) -> Result<(), FeedError> {
    new.as_file().sync_all()?;
    if target.exists() {
        let previous = target.with_extension("db.previous");
        let _ = fs::remove_file(&previous);
        fs::hard_link(target, &previous).or_else(|_| fs::copy(target, &previous).map(drop))?;
    }
    // Advisories are public. Other users may run the scanner too.
    let mut permissions = new.as_file().metadata()?.permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
    new.as_file().set_permissions(permissions)?;
    new.persist(target).map_err(|error| error.error)?;
    Ok(())
}
