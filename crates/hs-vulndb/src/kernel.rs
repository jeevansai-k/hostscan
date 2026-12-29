//! Which source files each kernel vulnerability is in, and how those files
//! become part of a kernel.

use std::collections::BTreeMap;
use std::path::Path;

use hs_kernel::{SourceFile, Version, Way};
use rusqlite::{Connection, OpenFlags, params};

use crate::DbError;

const APPLICATION_ID: i32 = 0x6873_6b65;
const SCHEMA_VERSION: i32 = 1;

const SCHEMA: &str = "
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;
    CREATE TABLE file (
        id INTEGER PRIMARY KEY,
                path TEXT NOT NULL,
        -- One line for each way to build it: `5.10,6.1 OPTION+OPTION module`.
        ways TEXT NOT NULL
    ) STRICT;
    CREATE TABLE cve_file (
        cve TEXT NOT NULL,
        file_id INTEGER NOT NULL REFERENCES file(id),
        PRIMARY KEY (cve, file_id)
    ) STRICT, WITHOUT ROWID;
";

/// File name of the kernel database.
pub const KERNEL_FILE: &str = "kernel.db";

/// The kernel database, opened read-only.
#[derive(Debug)]
pub struct KernelDb {
    db: Connection,
    versions: Vec<Version>,
}

fn versions(text: &str) -> Vec<Version> {
    text.split(',').filter_map(Version::parse).collect()
}

fn text(versions: &[Version]) -> String {
    versions
        .iter()
        .map(Version::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

impl KernelDb {
    /// Opens the database at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is missing or not a kernel database.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        db.pragma_update(None, "trusted_schema", false)?;
        let pragma = |name| db.pragma_query_value(None, name, |row| row.get::<_, i32>(0));
        if pragma("application_id")? != APPLICATION_ID || pragma("user_version")? != SCHEMA_VERSION
        {
            return Err(DbError::Incompatible(
                "not a kernel database of this version".to_owned(),
            ));
        }
        let known: String =
            db.query_row("SELECT value FROM meta WHERE key = 'versions'", [], |row| {
                row.get(0)
            })?;
        Ok(Self {
            versions: versions(&known),
            db,
        })
    }

    /// Kernel versions whose build files were read.
    #[must_use]
    pub fn versions(&self) -> &[Version] {
        &self.versions
    }

    /// Number of vulnerabilities, and when the database was built in seconds
    /// since 1970.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn summary(&self) -> Result<(u32, u64), DbError> {
        let count = "SELECT count(DISTINCT cve) FROM cve_file";
        let built: String =
            self.db
                .query_row("SELECT value FROM meta WHERE key = 'built_at'", [], |r| {
                    r.get(0)
                })?;
        Ok((
            self.db.query_row(count, [], |row| row.get(0))?,
            built.parse().unwrap_or(0),
        ))
    }

    /// The source files that the fix for `cve` changed. Empty if not known.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn files(&self, cve: &str) -> Result<Vec<SourceFile>, DbError> {
        let mut query = self.db.prepare_cached(
            "SELECT path, ways FROM cve_file JOIN file ON file.id = file_id
             WHERE cve = ? ORDER BY path",
        )?;
        let rows = query.query_map([cve], |row| {
            let (path, ways): (String, String) = (row.get(0)?, row.get(1)?);
            let ways = ways.lines().filter_map(|line| {
                let (known, line) = line.split_once(' ')?;
                let (options, module) = line.split_once(' ')?;
                let way = Way {
                    options: options
                        .split('+')
                        .filter(|o| !o.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    module: module.to_owned(),
                };
                Some((way, versions(known)))
            });
            Ok(SourceFile {
                path,
                ways: ways.collect(),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Creates a database at `path`, which must not exist or be empty. `cves`
    /// lists positions in `files`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub fn create(
        path: &Path,
        built_at: u64,
        known: &[Version],
        files: &[SourceFile],
        cves: &BTreeMap<String, Vec<usize>>,
    ) -> Result<(), DbError> {
        let mut db = Connection::open(path)?;
        db.pragma_update(None, "application_id", APPLICATION_ID)?;
        db.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        let tx = db.transaction()?;
        tx.execute_batch(SCHEMA)?;
        {
            let mut insert = tx.prepare("INSERT INTO file VALUES (?, ?, ?)")?;
            for (id, file) in files.iter().enumerate() {
                let ways: Vec<_> = file
                    .ways
                    .iter()
                    .map(|(way, known)| {
                        let options: Vec<_> = way.options.iter().map(String::as_str).collect();
                        format!("{} {} {}", text(known), options.join("+"), way.module)
                    })
                    .collect();
                insert.execute(params![id, file.path, ways.join("\n")])?;
            }
            let mut insert = tx.prepare("INSERT OR IGNORE INTO cve_file VALUES (?, ?)")?;
            for (cve, positions) in cves {
                for position in positions {
                    insert.execute(params![cve, position])?;
                }
            }
            let mut insert = tx.prepare("INSERT INTO meta VALUES (?, ?)")?;
            insert.execute(["built_at", &built_at.to_string()])?;
            insert.execute(["versions", &text(known)])?;
        }
        tx.commit()?;
        db.execute_batch("VACUUM")?;
        db.close().map_err(|(_, error)| error.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(KERNEL_FILE);
        let versions: Vec<_> = ["5.10", "6.1"]
            .iter()
            .filter_map(|v| Version::parse(v))
            .collect();
        let way = |options: &[&str], module: &str, versions: &[Version]| {
            let options = options.iter().map(|o| (*o).to_owned()).collect();
            (
                Way {
                    options,
                    module: module.to_owned(),
                },
                versions.to_vec(),
            )
        };
        let files = [
            SourceFile {
                path: "a.c".to_owned(),
                ways: vec![
                    way(&[], "a", &versions),
                    way(&["X", "Y"], "b", &versions[1..]),
                ],
            },
            SourceFile {
                path: "b.h".to_owned(),
                ways: Vec::new(),
            },
        ];
        let cves = BTreeMap::from([("CVE-1".to_owned(), vec![0, 1, 1])]);
        KernelDb::create(&path, 7, &versions, &files, &cves).unwrap();
        let db = KernelDb::open(&path).unwrap();
        assert_eq!(db.files("CVE-1").unwrap(), files);
        assert_eq!(db.files("CVE-2").unwrap(), []);
        assert_eq!(db.versions(), versions);
        assert_eq!(db.summary().unwrap(), (1, 7));
    }
}
