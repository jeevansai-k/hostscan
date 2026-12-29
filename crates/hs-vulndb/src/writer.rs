//! Creates and updates a database. Used by the updater only.

use std::collections::HashMap;
use std::path::Path;

use hs_types::{Advisory, Affected, NameKind, VersionRange};
use rusqlite::{Connection, Transaction, params};

use crate::{APPLICATION_ID, DbError, FeedFile, Meta, SCHEMA_VERSION, check_format};

/// A database being written. Nobody else may use the file at the same time, so
/// write to a temporary file and move it into place afterwards.
#[derive(Debug)]
pub struct Writer {
    db: Connection,
    ecosystems: HashMap<String, i64>,
    packages: HashMap<String, i64>,
    versions: HashMap<String, i64>,
}

impl Writer {
    /// Creates an empty database at `path`, which must not exist or be empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written.
    pub fn create(path: &Path) -> Result<Self, DbError> {
        let db = connect(path)?;
        db.pragma_update(None, "application_id", APPLICATION_ID)?;
        db.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        db.execute_batch(include_str!("schema.sql"))?;
        Ok(Self {
            db,
            ecosystems: HashMap::new(),
            packages: HashMap::new(),
            versions: HashMap::new(),
        })
    }

    /// Opens an existing database to change it.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is not an advisory database.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let db = connect(path)?;
        check_format(&db)?;
        let load = |sql| -> Result<HashMap<String, i64>, rusqlite::Error> {
            db.prepare(sql)?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        };
        let ecosystems = load("SELECT name, id FROM ecosystem")?;
        let packages = load("SELECT name, id FROM package")?;
        let versions = load("SELECT text, id FROM version")?;
        Ok(Self {
            db,
            ecosystems,
            packages,
            versions,
        })
    }

    /// Removes `delete`, then adds `insert`, in one transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be written, or if an advisory
    /// already exists. Nothing is changed in that case.
    pub fn apply(
        &mut self,
        delete: &[String],
        insert: impl IntoIterator<Item = Advisory>,
    ) -> Result<(), DbError> {
        let tx = self.db.transaction()?;
        if !delete.is_empty() {
            tx.execute_batch("CREATE TEMP TABLE gone (id INTEGER PRIMARY KEY)")?;
            let mut mark =
                tx.prepare("INSERT INTO gone SELECT id FROM advisory WHERE native_id = ?")?;
            for native_id in delete {
                mark.execute([native_id])?;
            }
            drop(mark);
            tx.execute_batch(
                "DELETE FROM affected WHERE advisory_id IN gone;
                 DELETE FROM advisory_cve WHERE advisory_id IN gone;
                 DELETE FROM advisory WHERE id IN gone;
                 DROP TABLE gone;",
            )?;
        }
        for advisory in insert {
            tx.prepare_cached(
                "INSERT INTO advisory (native_id, vendor_severity, cvss_vector) VALUES (?, ?, ?)",
            )?
            .execute(params![
                advisory.native_id,
                advisory.severity.vendor,
                advisory.severity.cvss_vector
            ])?;
            let id = tx.last_insert_rowid();
            for cve in &advisory.cves {
                tx.prepare_cached("INSERT OR IGNORE INTO advisory_cve VALUES (?, ?)")?
                    .execute(params![id, cve])?;
            }
            for affected in &advisory.affected {
                let ecosystem = match self.ecosystems.get(&affected.ecosystem) {
                    Some(id) => *id,
                    None => {
                        let binary_names = affected.name_kind == NameKind::Binary;
                        tx.execute(
                            "INSERT INTO ecosystem (name, binary_names) VALUES (?, ?)",
                            params![affected.ecosystem, binary_names],
                        )?;
                        let id = tx.last_insert_rowid();
                        self.ecosystems.insert(affected.ecosystem.clone(), id);
                        id
                    }
                };
                let package = intern(&tx, "package (name)", &mut self.packages, &affected.name)?;
                insert_affected(&tx, &mut self.versions, [ecosystem, package, id], affected)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Records what the database was built from, then compacts and checks it.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be written or is inconsistent.
    pub fn finish(mut self, meta: &Meta, files: &[FeedFile]) -> Result<(), DbError> {
        let tx = self.db.transaction()?;
        tx.execute_batch("DELETE FROM feed_file; DELETE FROM meta;")?;
        {
            let mut insert = tx.prepare("INSERT INTO feed_file VALUES (?, ?, ?)")?;
            for file in files {
                insert.execute(params![file.name, file.crc32, file.size])?;
            }
            let mut insert = tx.prepare("INSERT INTO meta VALUES (?, ?)")?;
            for (key, value) in [
                ("source", meta.source.clone()),
                ("url", meta.url.clone()),
                ("checked_at", meta.checked_at.to_string()),
                ("skipped_files", meta.skipped_files.to_string()),
            ] {
                insert.execute([key, &value])?;
            }
        }
        tx.commit()?;
        if self.db.prepare("PRAGMA foreign_key_check")?.exists([])? {
            return Err(DbError::Incompatible(
                "the new database is inconsistent".to_owned(),
            ));
        }
        self.db.execute_batch("VACUUM")?;
        self.db.close().map_err(|(_, error)| error.into())
    }
}

fn connect(path: &Path) -> Result<Connection, DbError> {
    let db = Connection::open(path)?;
    // Safe because the file is only moved into place once it is complete.
    db.execute_batch(
        "PRAGMA journal_mode = MEMORY; PRAGMA synchronous = OFF; PRAGMA cache_size = -262144;",
    )?;
    db.pragma_update(None, "trusted_schema", false)?;
    // On by default. It would scan all of `affected` for every deleted
    // advisory. `finish` checks all references once instead.
    db.pragma_update(None, "foreign_keys", false)?;
    Ok(db)
}

/// Returns the ID of `text` in a table of unique strings, adding it if needed.
fn intern(
    tx: &Transaction<'_>,
    target: &str,
    known: &mut HashMap<String, i64>,
    text: &str,
) -> rusqlite::Result<i64> {
    if let Some(id) = known.get(text) {
        return Ok(*id);
    }
    tx.prepare_cached(&format!("INSERT INTO {target} VALUES (?)"))?
        .execute([text])?;
    let id = tx.last_insert_rowid();
    known.insert(text.to_owned(), id);
    Ok(id)
}

fn insert_affected(
    tx: &Transaction<'_>,
    known: &mut HashMap<String, i64>,
    [ecosystem, package, advisory]: [i64; 3],
    affected: &Affected,
) -> rusqlite::Result<()> {
    let mut version = |text: &Option<String>| {
        text.as_deref()
            .map(|text| intern(tx, "version (text)", known, text))
            .transpose()
    };
    let mut versions_json = (!affected.versions.is_empty())
        .then(|| serde_json::Value::from(affected.versions.clone()).to_string());
    // An entry without ranges still needs a row for its versions.
    let ranges: Vec<Option<&VersionRange>> = if affected.ranges.is_empty() {
        vec![None]
    } else {
        affected.ranges.iter().map(Some).collect()
    };
    for range in ranges {
        let empty = VersionRange {
            introduced: None,
            fixed: None,
            last_affected: None,
        };
        let bounds = range.unwrap_or(&empty);
        // One advisory can list the same package more than once.
        tx.prepare_cached(
            "INSERT INTO affected
             SELECT ?1, ?2, ?3, count(*), ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11 FROM affected
             WHERE ecosystem_id = ?1 AND package_id = ?2 AND advisory_id = ?3",
        )?
        .execute(params![
            ecosystem,
            package,
            advisory,
            version(&bounds.introduced)?,
            version(&bounds.fixed)?,
            version(&bounds.last_affected)?,
            range.is_some(),
            versions_json.take(),
            affected.module_stream,
            affected.urgency,
            affected.note,
        ])?;
    }
    Ok(())
}
