//! The advisory database: schema, reading and writing.
//!
//! There is one SQLite file per feed. The scanner only ever opens it read-only.

mod kernel;
mod reader;
mod signals;
mod writer;

use std::fmt;
use std::path::PathBuf;

pub use kernel::{KERNEL_FILE, KernelDb};
pub use reader::Db;
pub use signals::{SIGNALS_FILE, Signal, Signals, SignalsMeta};
pub use writer::Writer;

/// Written to the file header, so that other SQLite files are rejected.
const APPLICATION_ID: i32 = 0x6873_6462;
/// Raised whenever an older scanner could misread the file.
const SCHEMA_VERSION: i32 = 2;

/// The database could not be opened, read or written.
#[derive(Debug)]
pub enum DbError {
    /// SQLite reported an error.
    Sqlite(rusqlite::Error),
    /// The file is not an advisory database this version understands.
    Incompatible(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => error.fmt(f),
            Self::Incompatible(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for DbError {}

impl From<rusqlite::Error> for DbError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

/// Facts about the feed a database was built from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    /// Feed name, such as `Ubuntu`.
    pub source: String,
    /// Where it was downloaded from.
    pub url: String,
    /// When the feed was last checked for changes, in seconds since 1970.
    pub checked_at: u64,
    /// Files in the feed that could not be understood.
    pub skipped_files: u64,
}

/// One file in the feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedFile {
    /// File name.
    pub name: String,
    /// CRC-32 of the content.
    pub crc32: u32,
    /// Size of the content.
    pub size: u64,
}

/// Folder for the databases of the whole system.
pub const SYSTEM_DIR: &str = "/var/lib/hostscan";
/// Folder for data that comes with the program.
pub const SHARED_DIR: &str = "/usr/share/hostscan";

/// Folder for the databases of the current user.
#[must_use]
pub fn user_dir() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".local/share/hostscan"))
}

/// Name of the feed, and of its database file, for an OSV ecosystem.
#[must_use]
pub fn feed_name(ecosystem: &str) -> Option<&'static str> {
    match ecosystem.split(':').next()? {
        "Debian" => Some("debian"),
        "Ubuntu" => Some("ubuntu"),
        "Red Hat" => Some("redhat"),
        "Rocky Linux" => Some("rocky"),
        "AlmaLinux" => Some("almalinux"),
        "Alpine" => Some("alpine"),
        _ => None,
    }
}

fn check_format(db: &rusqlite::Connection) -> Result<(), DbError> {
    let pragma = |name| db.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
    if pragma("application_id")? != APPLICATION_ID {
        return Err(DbError::Incompatible("not a hostscan database".to_owned()));
    }
    let version = pragma("user_version")?;
    if version != SCHEMA_VERSION {
        return Err(DbError::Incompatible(format!(
            "database format {version} is not supported, expected {SCHEMA_VERSION}; run `hostscan-db update --full`"
        )));
    }
    Ok(())
}
