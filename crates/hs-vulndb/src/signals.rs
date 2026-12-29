//! How likely a vulnerability is to be exploited: CISA KEV and EPSS.
//!
//! These cover all CVEs, not one distribution, so they have their own file.

use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::DbError;

const APPLICATION_ID: i32 = 0x6873_7369;
const SCHEMA_VERSION: i32 = 1;

const SCHEMA: &str = "
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;
    CREATE TABLE epss (cve TEXT PRIMARY KEY, score REAL NOT NULL) STRICT, WITHOUT ROWID;
    CREATE TABLE kev (cve TEXT PRIMARY KEY, added TEXT NOT NULL) STRICT, WITHOUT ROWID;
";

/// File name of the signals database.
pub const SIGNALS_FILE: &str = "signals.db";

/// What is known about the exploitation of one CVE.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Signal {
    /// EPSS probability of exploitation within 30 days, from 0 to 1.
    pub epss: Option<f64>,
    /// Date the CVE was added to the CISA catalog of exploited vulnerabilities.
    pub kev_added: Option<String>,
}

/// Where the signals came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignalsMeta {
    /// When both sources were last downloaded, in seconds since 1970.
    pub checked_at: u64,
    /// EPSS model and date. Scores can jump when the model changes.
    pub epss_version: String,
    /// Version of the CISA catalog.
    pub kev_version: String,
}

/// The signals database, opened read-only.
#[derive(Debug)]
pub struct Signals(Connection);

impl Signals {
    /// Opens the database at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is missing or not a signals database.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        db.pragma_update(None, "trusted_schema", false)?;
        let pragma = |name| db.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
        if pragma("application_id")? != APPLICATION_ID || pragma("user_version")? != SCHEMA_VERSION
        {
            return Err(DbError::Incompatible(
                "not a signals database of this version; run `hostscan-db update` again".to_owned(),
            ));
        }
        Ok(Self(db))
    }

    /// Where the signals came from.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn meta(&self) -> Result<SignalsMeta, DbError> {
        let get = |key: &str| {
            self.0
                .query_row("SELECT value FROM meta WHERE key = ?", [key], |r| {
                    r.get::<_, String>(0)
                })
        };
        Ok(SignalsMeta {
            checked_at: get("checked_at")?.parse().unwrap_or(0),
            epss_version: get("epss_version")?,
            kev_version: get("kev_version")?,
        })
    }

    /// What is known about `cve`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn get(&self, cve: &str) -> Result<Signal, DbError> {
        let epss = self
            .0
            .prepare_cached("SELECT score FROM epss WHERE cve = ?")?
            .query_row([cve], |row| row.get(0))
            .optional()?;
        let kev_added = self
            .0
            .prepare_cached("SELECT added FROM kev WHERE cve = ?")?
            .query_row([cve], |row| row.get(0))
            .optional()?;
        Ok(Signal { epss, kev_added })
    }

    /// Creates a database at `path`, which must not exist or be empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub fn create(
        path: &Path,
        meta: &SignalsMeta,
        epss: &[(String, f64)],
        kev: &[(String, String)],
    ) -> Result<(), DbError> {
        let mut db = Connection::open(path)?;
        db.pragma_update(None, "application_id", APPLICATION_ID)?;
        db.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let tx = db.transaction()?;
        tx.execute_batch(SCHEMA)?;
        {
            let mut insert = tx.prepare("INSERT OR REPLACE INTO epss VALUES (?, ?)")?;
            for (cve, score) in epss {
                insert.execute(params![cve, score])?;
            }
            let mut insert = tx.prepare("INSERT OR REPLACE INTO kev VALUES (?, ?)")?;
            for (cve, added) in kev {
                insert.execute([cve, added])?;
            }
            let mut insert = tx.prepare("INSERT INTO meta VALUES (?, ?)")?;
            insert.execute(["checked_at", &meta.checked_at.to_string()])?;
            insert.execute(["epss_version", &meta.epss_version])?;
            insert.execute(["kev_version", &meta.kev_version])?;
        }
        tx.commit()?;
        db.close().map_err(|(_, error)| error.into())
    }
}
