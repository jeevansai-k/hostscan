//! Bundles: databases with a signed list of contents, for machines that do not
//! download from the vendors themselves.
//!
//! A bundle is a folder:
//!
//! - `manifest.json` lists the files with their hashes, a version number that
//!   rises with each bundle, and an expiry date.
//! - `manifest.json.minisig` is its signature, made with `minisign`.
//! - `debian.db.zst` and so on are the databases.
//!
//! The signature proves who made the bundle. It says nothing about whether the
//! vendors' data was genuine when that person downloaded it.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

use hs_vulndb::{Db, DbError, KERNEL_FILE, KernelDb, SIGNALS_FILE, Signals};
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::{Feed, FeedError, install, now};

/// Name of the list of contents.
pub const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "manifest.json.minisig";
/// Remembers which bundle was installed last.
const INSTALLED: &str = "bundle-version";

const FORMAT: u32 = 1;
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_DATABASE: u64 = 4 << 30;
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    format: u32,
    version: u64,
    /// Seconds since 1970.
    created: u64,
    /// Seconds since 1970.
    expires: u64,
    files: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// Name of the database, such as `debian.db`. In the bundle it is
    /// compressed and has `.zst` at the end.
    name: String,
    /// Size of the database before compression.
    size: u64,
    /// SHA-256 of the compressed file.
    sha256: String,
}

fn invalid(reason: impl Into<String>) -> FeedError {
    FeedError::Invalid(reason.into())
}

/// The files that a bundle can contain. Nothing else is ever written.
fn known_files() -> impl Iterator<Item = String> {
    Feed::ALL
        .into_iter()
        .map(|feed| feed.file_name())
        .chain([SIGNALS_FILE.to_owned(), KERNEL_FILE.to_owned()])
}

/// Checks that a file is the database that its name promises.
fn check(name: &str, path: &Path) -> Result<(), DbError> {
    match name {
        SIGNALS_FILE => Signals::open(path)?.meta().map(drop),
        KERNEL_FILE => KernelDb::open(path)?.summary().map(drop),
        _ => Db::open(path)?.meta().map(drop),
    }
}

/// Passes everything on to `out` and computes the hash.
struct Hashing<W> {
    out: W,
    hash: Sha256,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let count = self.out.write(data)?;
        self.hash.update(data.get(..count).unwrap_or_default());
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn hex(hash: Sha256) -> String {
    hash.finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Copies the databases in `dir` to a new bundle in the folder `bundle`. The
/// manifest still has to be signed.
///
/// # Errors
///
/// Returns an error if a file cannot be read or written, or if `bundle` exists.
pub fn export_bundle(
    dir: &Path,
    bundle: &Path,
    version: u64,
    valid_days: u32,
) -> Result<String, FeedError> {
    fs::create_dir(bundle)?;
    let mut files = Vec::new();
    for name in known_files() {
        let source = dir.join(&name);
        if !source.exists() {
            continue;
        }
        check(&name, &source)?;
        let target = File::create_new(bundle.join(format!("{name}.zst")))?;
        let hashing = Hashing {
            out: target,
            hash: Sha256::new(),
        };
        let mut encoder = zstd::Encoder::new(hashing, 12)?;
        let size = io::copy(&mut File::open(&source)?, &mut encoder)?;
        let sha256 = hex(encoder.finish()?.hash);
        files.push(Entry { name, size, sha256 });
    }
    if files.is_empty() {
        return Err(invalid(format!("no databases in {}", dir.display())));
    }
    let created = now();
    let expires = created + u64::from(valid_days) * SECONDS_PER_DAY;
    let count = files.len();
    let manifest = Manifest {
        format: FORMAT,
        version,
        created,
        expires,
        files,
    };
    let text = serde_json::to_string_pretty(&manifest).map_err(io::Error::from)?;
    fs::write(bundle.join(MANIFEST), text + "\n")?;
    Ok(format!(
        "Bundle {version}: {count} databases, valid for {valid_days} days"
    ))
}

/// Installs the bundle in the folder `bundle` into `dir`, if it was signed with
/// the key in `public_key`, has not expired, and is not older than the last one.
///
/// # Errors
///
/// Returns an error if the bundle is rejected or cannot be installed. Then no
/// database has changed, except if the disk fails half-way.
pub fn import_bundle(dir: &Path, bundle: &Path, public_key: &str) -> Result<String, FeedError> {
    let key = PublicKey::decode(public_key.trim())
        .or_else(|_| PublicKey::from_base64(public_key.trim()))
        .map_err(|error| invalid(format!("unusable public key: {error}")))?;
    let manifest = read_small(&bundle.join(MANIFEST))?;
    let signature = String::from_utf8(read_small(&bundle.join(SIGNATURE))?)
        .ok()
        .and_then(|text| Signature::decode(&text).ok())
        .ok_or_else(|| invalid("the signature is damaged"))?;
    // Nothing in the bundle is looked at before this.
    key.verify(&manifest, &signature, false)
        .map_err(|error| invalid(format!("the signature does not match: {error}")))?;

    let manifest: Manifest = serde_json::from_slice(&manifest)
        .map_err(|error| invalid(format!("the manifest is damaged: {error}")))?;
    if manifest.format != FORMAT {
        return Err(invalid("this bundle needs another version of hostscan-db"));
    }
    if manifest.expires <= now() {
        return Err(invalid("the bundle has expired"));
    }
    fs::create_dir_all(dir)?;
    let marker = dir.join(INSTALLED);
    let last = match fs::read_to_string(&marker) {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| invalid(format!("{} is damaged", marker.display())))?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error.into()),
    };
    if manifest.version < last {
        return Err(invalid(format!(
            "bundle {} is older than bundle {last}, which was installed before",
            manifest.version
        )));
    }

    // Check all files before replacing any.
    let mut ready = Vec::new();
    for entry in &manifest.files {
        if !known_files().any(|name| name == entry.name) {
            return Err(invalid(format!("unknown file {:?}", entry.name)));
        }
        ready.push((entry, unpack(dir, bundle, entry)?));
    }
    let count = ready.len();
    // Written first: if this stops half-way, an older bundle stays rejected.
    let mut file = NamedTempFile::new_in(dir)?;
    writeln!(file, "{}", manifest.version)?;
    file.persist(&marker).map_err(|error| error.error)?;
    for (entry, file) in ready {
        install(file, &dir.join(&entry.name))?;
    }
    Ok(format!(
        "Installed bundle {} with {count} databases",
        manifest.version
    ))
}

fn read_small(path: &Path) -> Result<Vec<u8>, FeedError> {
    let mut content = Vec::new();
    let file = File::open(path)
        .map_err(|error| invalid(format!("cannot read {}: {error}", path.display())))?;
    file.take(MAX_MANIFEST).read_to_end(&mut content)?;
    Ok(content)
}

/// Checks the hash of a file, then decompresses it and checks what it is.
fn unpack(dir: &Path, bundle: &Path, entry: &Entry) -> Result<NamedTempFile, FeedError> {
    let damaged = |why: &str| invalid(format!("{}: {why}", entry.name));
    let source = File::open(bundle.join(format!("{}.zst", entry.name)))
        .map_err(|error| damaged(&error.to_string()))?;
    // Work on a private copy, so that nobody can change it after the check.
    let mut copy = Hashing {
        out: tempfile::tempfile_in(dir)?,
        hash: Sha256::new(),
    };
    io::copy(&mut source.take(MAX_DATABASE), &mut copy)?;
    if hex(copy.hash) != entry.sha256.to_ascii_lowercase() {
        return Err(damaged("the content does not match the manifest"));
    }
    let mut copy = copy.out;
    io::Seek::rewind(&mut copy)?;
    let mut file = NamedTempFile::new_in(dir)?;
    let limit = entry.size.min(MAX_DATABASE);
    let decoder = zstd::Decoder::new(BufReader::new(copy))?;
    let size = io::copy(&mut decoder.take(limit.saturating_add(1)), &mut file)?;
    if size != entry.size {
        return Err(damaged("the size does not match the manifest"));
    }
    check(&entry.name, file.path()).map_err(|error| damaged(&error.to_string()))?;
    Ok(file)
}
