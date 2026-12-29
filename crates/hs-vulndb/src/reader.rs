//! Read access for the scanner.

use std::path::Path;

use hs_types::{Advisory, AdvisoryStore, Affected, NameKind, Severity, StoreError, VersionRange};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};

use crate::{DbError, FeedFile, Meta, check_format};

/// An advisory database, opened read-only.
#[derive(Debug)]
pub struct Db(Connection);

impl Db {
    /// Opens the database at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is missing or not an advisory database.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(path, flags)?;
        db.pragma_update(None, "trusted_schema", false)?;
        check_format(&db)?;
        Ok(Self(db))
    }

    /// Facts about the feed.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read or a value is missing.
    pub fn meta(&self) -> Result<Meta, DbError> {
        let get = |key: &str| {
            self.0
                .query_row("SELECT value FROM meta WHERE key = ?", [key], |r| {
                    r.get::<_, String>(0)
                })
        };
        let number = |key| {
            let text = get(key)?;
            text.parse()
                .map_err(|_| DbError::Incompatible(format!("invalid {key}: {text:?}")))
        };
        Ok(Meta {
            source: get("source")?,
            url: get("url")?,
            checked_at: number("checked_at")?,
            skipped_files: number("skipped_files")?,
        })
    }

    /// The files the database was built from.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn feed_files(&self) -> Result<Vec<FeedFile>, DbError> {
        let mut statement = self.0.prepare("SELECT name, crc32, size FROM feed_file")?;
        let files = statement.query_map([], |row| {
            Ok(FeedFile {
                name: row.get(0)?,
                crc32: row.get(1)?,
                size: row.get(2)?,
            })
        })?;
        Ok(files.collect::<Result<_, _>>()?)
    }

    /// Number of advisories.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    pub fn advisory_count(&self) -> Result<u64, DbError> {
        Ok(self
            .0
            .query_row("SELECT count(*) FROM advisory", [], |row| row.get(0))?)
    }

    fn kind(&self, ecosystem: &str) -> rusqlite::Result<Option<NameKind>> {
        let mut find = self
            .0
            .prepare_cached("SELECT binary_names FROM ecosystem WHERE name = ?")?;
        let binary: Option<bool> = find.query_row([ecosystem], |row| row.get(0)).optional()?;
        Ok(binary.map(|binary| {
            if binary {
                NameKind::Binary
            } else {
                NameKind::Source
            }
        }))
    }

    fn query(&self, ecosystem: &str, name: &str) -> rusqlite::Result<Vec<Advisory>> {
        let mut advisories = self.0.prepare_cached(
            "SELECT a.id, a.native_id, a.vendor_severity, a.cvss_vector,
                    x.has_range, i.text, f.text, l.text, x.versions_json, x.urgency,
                    x.module_stream, x.note
             FROM affected x
             JOIN advisory a ON a.id = x.advisory_id
             LEFT JOIN version i ON i.id = x.introduced
             LEFT JOIN version f ON f.id = x.fixed
             LEFT JOIN version l ON l.id = x.last_affected
             WHERE x.ecosystem_id = (SELECT id FROM ecosystem WHERE name = ?)
               AND x.package_id = (SELECT id FROM package WHERE name = ?)
             ORDER BY x.advisory_id, x.seq",
        )?;
        let mut cves = self
            .0
            .prepare_cached("SELECT cve FROM advisory_cve WHERE advisory_id = ? ORDER BY cve")?;

        let Some(name_kind) = self.kind(ecosystem)? else {
            return Ok(Vec::new());
        };
        let mut found: Vec<Advisory> = Vec::new();
        let mut last_id: Option<i64> = None;
        let mut rows = advisories.query([ecosystem, name])?;
        while let Some(row) = rows.next()? {
            let id = row.get(0)?;
            let affected = affected(row, ecosystem, name, name_kind)?;
            match found.last_mut() {
                Some(advisory) if last_id == Some(id) => advisory.affected.push(affected),
                _ => found.push(Advisory {
                    native_id: row.get(1)?,
                    cves: cves
                        .query_map([id], |r| r.get(0))?
                        .collect::<Result<_, _>>()?,
                    severity: Severity {
                        vendor: row.get(2)?,
                        cvss_vector: row.get(3)?,
                    },
                    affected: vec![affected],
                }),
            }
            last_id = Some(id);
        }
        Ok(found)
    }
}

fn affected(
    row: &Row<'_>,
    ecosystem: &str,
    name: &str,
    name_kind: NameKind,
) -> rusqlite::Result<Affected> {
    let mut ranges = Vec::new();
    if row.get(4)? {
        let (introduced, fixed, last_affected) = (row.get(5)?, row.get(6)?, row.get(7)?);
        ranges.push(VersionRange {
            introduced,
            fixed,
            last_affected,
        });
    }
    let versions = match row.get::<_, Option<String>>(8)? {
        Some(json) => serde_json::from_str(&json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, error.into())
        })?,
        None => Vec::new(),
    };
    Ok(Affected {
        ecosystem: ecosystem.to_owned(),
        name: name.to_owned(),
        name_kind,
        module_stream: row.get(10)?,
        ranges,
        versions,
        urgency: row.get(9)?,
        note: row.get(11)?,
    })
}

fn store_error(error: rusqlite::Error) -> StoreError {
    StoreError(error.to_string())
}

impl AdvisoryStore for Db {
    fn name_kind(&self, ecosystem: &str) -> Result<Option<NameKind>, StoreError> {
        self.kind(ecosystem).map_err(store_error)
    }

    fn has_record(&self, ecosystem: &str, cve: &str) -> Result<bool, StoreError> {
        // Includes records that hold nothing for the scanner, such as withdrawn ones.
        let vendor = ecosystem
            .split(':')
            .next()
            .unwrap_or_default()
            .to_uppercase();
        self.0
            .prepare_cached("SELECT 1 FROM feed_file WHERE name = ?")
            .and_then(|mut find| find.exists([format!("{vendor}-{cve}.json")]))
            .map_err(store_error)
    }

    fn lookup(&self, ecosystem: &str, name: &str) -> Result<Vec<Advisory>, StoreError> {
        self.query(ecosystem, name).map_err(store_error)
    }
}
