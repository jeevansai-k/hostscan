//! The RPM database of RHEL 9 and its relatives: one SQLite table with a binary
//! header for each package.
//!
//! Everything in the file is checked before use. See docs/spikes/rpmdb-crate.md
//! for what goes wrong otherwise.

use std::collections::HashMap;
use std::io::ErrorKind;

use hs_fsroot::Root;
use hs_types::{Confidence, Package, Provenance, Scheme};
use rusqlite::Connection;
use rusqlite::limits::Limit;

use crate::owners::canonical;
use crate::{MIB, sqlite_wal};

/// The second path is used by newer distributions.
const PATHS: [&str; 2] = [
    "/var/lib/rpm/rpmdb.sqlite",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
];

const MAX_DATABASE: u64 = 1024 * MIB;
const MAX_HEADER: i32 = 64 << 20;
const MAX_PACKAGES: usize = 200_000;
const MAX_TAGS: usize = 65_536;

const NAME: u32 = 1000;
const VERSION: u32 = 1001;
const RELEASE: u32 = 1002;
const EPOCH: u32 = 1003;
const VENDOR: u32 = 1011;
const ARCH: u32 = 1022;
const SOURCE_RPM: u32 = 1044;
const DIR_INDEXES: u32 = 1116;
const BASE_NAMES: u32 = 1117;
const DIR_NAMES: u32 = 1118;
const MODULARITY_LABEL: u32 = 5096;

const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;
const TYPE_STRING_ARRAY: u32 = 8;

/// The parts of a package header that the scanner needs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Header {
    /// Package name.
    pub name: String,
    /// `None` if the package has no epoch.
    pub epoch: Option<u32>,
    /// Version, without epoch and release.
    pub version: String,
    /// Release.
    pub release: String,
    /// Architecture.
    pub arch: String,
    /// Who built it.
    pub vendor: String,
    /// File name of the source package.
    pub source_rpm: String,
    /// Module name, stream, version and context, separated by colons.
    pub module: String,
    /// Installed files.
    pub files: Vec<String>,
}

/// Reads all headers. The second value describes each one that could not be
/// used.
///
/// # Errors
///
/// Returns a description if the database cannot be read at all.
pub(crate) fn headers(root: &Root) -> Result<(Vec<Header>, Vec<String>), (String, String)> {
    let mut content = Err((PATHS[0].to_owned(), "not found".to_owned()));
    for path in PATHS {
        match root.read(path, MAX_DATABASE) {
            Ok(database) => {
                content = Ok((path, database));
                break;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                content = Err((path.to_owned(), error.to_string()));
                break;
            }
        }
    }
    let (path, mut database) = content?;
    let failed = |detail: String| (path.to_owned(), detail);
    // Recent changes can still be in a separate log.
    let log = root
        .read(&format!("{path}-wal"), MAX_DATABASE)
        .unwrap_or_default();
    sqlite_wal::apply(&mut database, &log).map_err(|e| failed(e.to_owned()))?;
    read_database(&database).map_err(|error| failed(error.to_string()))
}

fn read_database(content: &[u8]) -> rusqlite::Result<(Vec<Header>, Vec<String>)> {
    // Working on a copy in memory needs no access to the original, which may be
    // on a read-only disk or in use.
    let mut db = Connection::open_in_memory()?;
    db.deserialize_read_exact("main", content, content.len(), true)?;
    db.pragma_update(None, "trusted_schema", false)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_HEADER)?;
    // A view could produce an endless number of rows.
    let kind: String = db.query_row(
        "SELECT type FROM sqlite_schema WHERE name = 'Packages'",
        [],
        |r| r.get(0),
    )?;
    if kind != "table" {
        return Err(rusqlite::Error::InvalidQuery);
    }

    let (mut headers, mut errors) = (Vec::new(), Vec::new());
    let mut statement = db.prepare("SELECT blob FROM Packages")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if headers.len() + errors.len() >= MAX_PACKAGES {
            errors.push(format!("more than {MAX_PACKAGES} packages"));
            break;
        }
        let blob = row.get_ref(0)?.as_blob().map_err(|error| error.to_string());
        match blob.and_then(|blob| parse_header(blob).map_err(str::to_owned)) {
            // Keys of repositories are stored like packages.
            Ok(header) if header.name == "gpg-pubkey" => {}
            Ok(header) => headers.push(header),
            Err(error) => errors.push(format!(
                "package {}: {error}",
                headers.len() + errors.len() + 1
            )),
        }
    }
    Ok((headers, errors))
}

/// Parses one package header: a count of tags, the size of the data, the tags
/// (number, type, offset, count), and the data. Numbers are big-endian.
///
/// # Errors
///
/// Returns a description if the header is damaged.
pub fn parse_header(blob: &[u8]) -> Result<Header, &'static str> {
    let word = |at: usize| -> Result<usize, &'static str> {
        let bytes = blob
            .get(at..at + 4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok());
        let value = u32::from_be_bytes(bytes.ok_or("the header is cut off")?);
        usize::try_from(value).map_err(|_| "a number is too large")
    };
    let (tags, size) = (word(0)?, word(4)?);
    if tags == 0 || tags > MAX_TAGS {
        return Err("the number of tags is wrong");
    }
    let data = blob.get(8 + tags * 16..).filter(|data| data.len() == size);
    let data = data.ok_or("the size of the data is wrong")?;

    let mut header = Header::default();
    let (mut directories, mut indexes, mut names) = (Vec::new(), Vec::new(), Vec::new());
    let mut seen: HashMap<u32, (&[u8], usize)> = HashMap::new();
    for i in 0..tags {
        let at = 8 + i * 16;
        let tag = u32::try_from(word(at)?).unwrap_or(0);
        let expected = match tag {
            NAME | VERSION | RELEASE | VENDOR | ARCH | SOURCE_RPM | MODULARITY_LABEL => TYPE_STRING,
            EPOCH | DIR_INDEXES => TYPE_INT32,
            BASE_NAMES | DIR_NAMES => TYPE_STRING_ARRAY,
            _ => continue,
        };
        if word(at + 4)? != expected as usize {
            return Err("a tag has the wrong type");
        }
        let count = word(at + 12)?;
        let value = data
            .get(word(at + 8)?..)
            .ok_or("a tag points outside the data")?;
        // Packages of RHEL 10 name their source package twice. That is fine as
        // long as both agree. If not, other programs could see another package.
        if let Some((first, first_count)) = seen.insert(tag, (value, count)) {
            let same = first_count == count
                && if expected == TYPE_INT32 {
                    numbers(first, count)? == numbers(value, count)?
                } else {
                    strings(first, count)? == strings(value, count)?
                };
            if !same {
                return Err("a tag appears twice with different values");
            }
            continue;
        }
        let text = || strings(value, 1).map(|mut list| list.pop().unwrap_or_default());
        match tag {
            NAME => header.name = text()?,
            VERSION => header.version = text()?,
            RELEASE => header.release = text()?,
            VENDOR => header.vendor = text()?,
            ARCH => header.arch = text()?,
            SOURCE_RPM => header.source_rpm = text()?,
            MODULARITY_LABEL => header.module = text()?,
            EPOCH => header.epoch = numbers(value, 1)?.first().copied(),
            DIR_INDEXES => indexes = numbers(value, count)?,
            BASE_NAMES => names = strings(value, count)?,
            _ => directories = strings(value, count)?,
        }
    }
    if header.name.is_empty() || header.version.is_empty() || header.release.is_empty() {
        return Err("name, version or release is missing");
    }
    if names.len() != indexes.len() {
        return Err("the file list is inconsistent");
    }
    for (name, index) in names.iter().zip(indexes) {
        let directory = usize::try_from(index).ok().and_then(|i| directories.get(i));
        header.files.push(format!(
            "{}{name}",
            directory.ok_or("the file list is inconsistent")?
        ));
    }
    Ok(header)
}

/// Strings that end with a zero byte. The root folder has an empty name, so
/// empty strings must be kept.
fn strings(data: &[u8], count: usize) -> Result<Vec<String>, &'static str> {
    // Each string takes at least one byte. This stops huge counts early.
    if count > data.len() {
        return Err("a list is longer than the data");
    }
    let mut rest = data;
    let mut list = Vec::new();
    for _ in 0..count {
        let end = rest
            .iter()
            .position(|c| *c == 0)
            .ok_or("a string has no end")?;
        let (text, tail) = rest.split_at(end);
        list.push(String::from_utf8_lossy(text).into_owned());
        rest = tail.get(1..).unwrap_or_default();
    }
    Ok(list)
}

fn numbers(data: &[u8], count: usize) -> Result<Vec<u32>, &'static str> {
    let bytes = count.checked_mul(4).and_then(|size| data.get(..size));
    let (words, _) = bytes
        .ok_or("a list is longer than the data")?
        .as_chunks::<4>();
    Ok(words.iter().map(|word| u32::from_be_bytes(*word)).collect())
}

impl Header {
    /// `epoch:version-release`, as advisories write it.
    #[must_use]
    pub fn full_version(&self) -> String {
        format!(
            "{}:{}-{}",
            self.epoch.unwrap_or(0),
            self.version,
            self.release
        )
    }

    /// Converts to the common form. `vendors` are the names that the
    /// distribution uses for itself.
    pub(crate) fn package(self, ecosystem: &str, vendors: &[&str]) -> Package {
        let version = self.full_version();
        // The file name is `name-version-release.src.rpm`.
        let source = self
            .source_rpm
            .strip_suffix(".src.rpm")
            .and_then(|name| name.rsplitn(3, '-').nth(2))
            .filter(|name| !name.is_empty());
        let provenance = if vendors.contains(&self.vendor.as_str()) {
            Provenance::Distro {
                ecosystem: ecosystem.to_owned(),
            }
        } else if self.vendor.is_empty() || self.vendor == "(none)" {
            Provenance::Unknown
        } else {
            Provenance::ThirdParty {
                origin: self.vendor.clone(),
            }
        };
        Package {
            scheme: Scheme::Rpm,
            source_name: source.unwrap_or(&self.name).to_owned(),
            source_version: version.clone(),
            version,
            arch: self.arch,
            // Name and stream. The rest identifies the build.
            module_stream: (!self.module.is_empty()).then(|| {
                self.module
                    .splitn(3, ':')
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(":")
            }),
            name: self.name,
            provenance,
            provenance_confidence: Confidence::High,
        }
    }
}

/// Finds the owners of `wanted`, whose keys are canonical paths.
pub(crate) fn owners(
    root: &Root,
    packages: &[Package],
    wanted: &HashMap<String, Vec<&String>>,
) -> HashMap<String, usize> {
    let mut index: HashMap<(&str, &str, &str), usize> = HashMap::new();
    for (i, package) in packages.iter().enumerate() {
        index.insert((&package.name, &package.version, &package.arch), i);
    }
    let mut owners = HashMap::new();
    for header in headers(root)
        .map(|(headers, _)| headers)
        .unwrap_or_default()
    {
        let version = header.full_version();
        let key = (header.name.as_str(), version.as_str(), header.arch.as_str());
        let Some(package) = index.get(&key) else {
            continue;
        };
        for file in &header.files {
            for path in wanted.get(&canonical(file)).into_iter().flatten() {
                owners.entry((*path).clone()).or_insert(*package);
            }
        }
    }
    owners
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a header from tags. Each value is given as raw bytes and a count.
    fn blob(tags: &[(u32, u32, &[u8], u32)]) -> Vec<u8> {
        let (mut index, mut data) = (Vec::new(), Vec::new());
        for (tag, kind, value, count) in tags {
            // Numbers are aligned.
            while *kind == TYPE_INT32 && data.len() % 4 != 0 {
                data.push(0);
            }
            for word in [*tag, *kind, u32::try_from(data.len()).unwrap(), *count] {
                index.extend_from_slice(&word.to_be_bytes());
            }
            data.extend_from_slice(value);
        }
        let mut blob = Vec::new();
        for size in [tags.len(), data.len()] {
            blob.extend_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
        }
        [blob, index, data].concat()
    }

    const BASIC: [(u32, u32, &[u8], u32); 3] = [
        (NAME, TYPE_STRING, b"openssl-libs\0", 1),
        (VERSION, TYPE_STRING, b"3.0.7\0", 1),
        (RELEASE, TYPE_STRING, b"24.el9\0", 1),
    ];

    fn with(more: &[(u32, u32, &'static [u8], u32)]) -> Result<Header, &'static str> {
        parse_header(&blob(&[&BASIC[..], more].concat()))
    }

    #[test]
    fn reads_a_header() {
        let header = with(&[
            (EPOCH, TYPE_INT32, &[0, 0, 0, 1], 1),
            (
                SOURCE_RPM,
                TYPE_STRING,
                b"openssl-3.0.7-24.el9.src.rpm\0",
                1,
            ),
            (VENDOR, TYPE_STRING, b"Rocky\0", 1),
            (MODULARITY_LABEL, TYPE_STRING, b"nodejs:20:9070:rhel9\0", 1),
            (DIR_INDEXES, TYPE_INT32, &[0, 0, 0, 1, 0, 0, 0, 0], 2),
            // The root folder has an empty name. Dropping it would shift the rest.
            (BASE_NAMES, TYPE_STRING_ARRAY, b"\0libssl.so.3\0", 2),
            (DIR_NAMES, TYPE_STRING_ARRAY, b"/usr/lib64/\0/\0", 2),
            (1234, 99, b"", 7),
        ])
        .unwrap();
        assert_eq!(header.files, ["/", "/usr/lib64/libssl.so.3"]);
        let package = header.package(
            "Rocky Linux:9",
            &["Rocky Enterprise Software Foundation", "Rocky"],
        );
        assert_eq!(package.version, "1:3.0.7-24.el9");
        assert_eq!(package.source_name, "openssl");
        assert_eq!(package.module_stream.as_deref(), Some("nodejs:20"));
        assert_eq!(
            package.provenance,
            Provenance::Distro {
                ecosystem: "Rocky Linux:9".to_owned()
            }
        );
    }

    #[test]
    fn rejects_damaged_headers() {
        assert!(with(&[]).is_ok());
        for bad in [
            with(&[(EPOCH, TYPE_STRING, b"1\0", 1)]),
            with(&[(NAME, TYPE_STRING, b"again\0", 1)]),
            with(&[(VENDOR, TYPE_STRING, b"no end", 1)]),
            with(&[(BASE_NAMES, TYPE_STRING_ARRAY, b"a\0", u32::MAX)]),
            with(&[(DIR_INDEXES, TYPE_INT32, &[0, 0, 0, 0], u32::MAX)]),
            with(&[(BASE_NAMES, TYPE_STRING_ARRAY, b"a\0", 1)]),
            with(&[
                (BASE_NAMES, TYPE_STRING_ARRAY, b"a\0", 1),
                (DIR_INDEXES, TYPE_INT32, &[0, 0, 0, 9], 1),
                (DIR_NAMES, TYPE_STRING_ARRAY, b"/\0", 1),
            ]),
        ] {
            assert!(bad.is_err(), "{bad:?}");
        }
        let good = blob(&BASIC);
        for length in 0..good.len() {
            assert!(parse_header(&good[..length]).is_err(), "{length}");
        }
    }

    /// All packages of RHEL 10 and its rebuilds are like this.
    #[test]
    fn accepts_the_same_value_twice() {
        let source = (
            SOURCE_RPM,
            TYPE_STRING,
            &b"bash-5.2.26-6.el10.src.rpm\0"[..],
            1,
        );
        assert_eq!(
            with(&[source, source]).unwrap().source_rpm,
            "bash-5.2.26-6.el10.src.rpm"
        );
        let other = (
            SOURCE_RPM,
            TYPE_STRING,
            &b"curl-8.9.1-5.el10.src.rpm\0"[..],
            1,
        );
        assert!(with(&[source, other]).is_err());
        let epoch = |n: &'static [u8]| (EPOCH, TYPE_INT32, n, 1);
        assert!(with(&[epoch(&[0, 0, 0, 1]), epoch(&[0, 0, 0, 1])]).is_ok());
        assert!(with(&[epoch(&[0, 0, 0, 1]), epoch(&[0, 0, 0, 2])]).is_err());
    }

    #[test]
    fn a_damaged_package_does_not_hide_the_others() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
            .unwrap();
        for value in [&blob(&BASIC)[..], b"damaged", &blob(&BASIC)] {
            db.execute("INSERT INTO Packages (blob) VALUES (?)", [value])
                .unwrap();
        }
        let (headers, errors) = read_database(&db.serialize("main").unwrap()).unwrap();
        assert_eq!((headers.len(), errors.len()), (2, 1));
    }

    /// See `.cargo/config.toml`. A file can hold such tables, and then a query
    /// would run the code of the module.
    #[test]
    fn sqlite_has_no_modules_that_a_file_could_start() {
        let db = Connection::open_in_memory().unwrap();
        for module in ["fts3", "fts4", "fts5", "rtree", "geopoly", "dbstat"] {
            let created = db.execute(
                &format!("CREATE VIRTUAL TABLE t USING {module}(a, b, c)"),
                [],
            );
            let error = created.unwrap_err().to_string();
            assert!(error.contains("no such module"), "{module}: {error}");
        }
    }

    #[test]
    fn refuses_a_view() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE VIEW Packages(blob) AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n FROM r) SELECT zeroblob(9) FROM r").unwrap();
        assert!(read_database(&db.serialize("main").unwrap()).is_err());
        assert!(read_database(b"not a database").is_err());
        assert!(read_database(b"").is_err());
    }
}
