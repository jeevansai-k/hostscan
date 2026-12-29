//! Builds the kernel database from the kernel project's CVE records and from
//! kernel source archives.
//!
//! Neither can be fetched in a compact form, so this runs when a release is
//! made, not on every machine.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::thread;

use flate2::read::GzDecoder;
use hs_kernel::{BuildFiles, SourceFile, Version, Way};
use hs_vulndb::{KERNEL_FILE, KernelDb};
use serde::Deserialize;
use tempfile::NamedTempFile;

use crate::{FeedError, now};

const MAX_BUILD_FILE: u64 = 4 << 20;

#[derive(Deserialize)]
struct Record {
    #[serde(rename = "cveMetadata")]
    metadata: Metadata,
    containers: Containers,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "cveId")]
    id: String,
}

#[derive(Deserialize)]
struct Containers {
    cna: Cna,
}

#[derive(Deserialize)]
struct Cna {
    #[serde(default)]
    affected: Vec<Product>,
}

#[derive(Deserialize)]
struct Product {
    #[serde(default, rename = "programFiles")]
    files: Vec<String>,
}

/// One version of the kernel source.
struct Tree {
    version: Version,
    files: BTreeSet<String>,
    build: BuildFiles,
}

/// Builds the database in `dir`. `records` is the folder `cve/published` of the
/// kernel project's `vulns` repository, and `sources` are archives such as
/// `linux-6.12.tar.gz`.
///
/// # Errors
///
/// Returns an error if the input cannot be read or the database not written.
pub fn build_kernel(dir: &Path, records: &Path, sources: &[PathBuf]) -> Result<String, FeedError> {
    let mut trees = thread::scope(|scope| {
        let threads: Vec<_> = sources
            .iter()
            .map(|source| scope.spawn(move || read_tree(source)))
            .collect();
        threads
            .into_iter()
            .map(|t| {
                t.join()
                    .unwrap_or_else(|_| Err(FeedError::Invalid("a thread failed".into())))
            })
            .collect::<Result<Vec<_>, _>>()
    })?;
    trees.sort_by_key(|tree| tree.version);

    let mut positions: HashMap<String, usize> = HashMap::new();
    let mut names: Vec<String> = Vec::new();
    let mut cves: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut years = fs::read_dir(records)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    years.sort();
    for year in years {
        if !year.is_dir() {
            continue;
        }
        // The order of the files must not matter for the result.
        let mut paths = fs::read_dir(year)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<Vec<_>, _>>()?;
        paths.sort();
        for path in paths {
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            let record: Record = serde_json::from_slice(&fs::read(&path)?)
                .map_err(|error| FeedError::Invalid(format!("{}: {error}", path.display())))?;
            let files: BTreeSet<String> = record
                .containers
                .cna
                .affected
                .into_iter()
                .flat_map(|a| a.files)
                .collect();
            let files = files.into_iter().map(|file| {
                *positions.entry(file).or_insert_with_key(|file| {
                    names.push(file.clone());
                    names.len() - 1
                })
            });
            cves.insert(record.metadata.id, files.collect());
        }
    }
    if cves.is_empty() {
        return Err(FeedError::Invalid(format!(
            "no records in {}",
            records.display()
        )));
    }

    let files: Vec<SourceFile> = names.into_iter().map(|path| locate(path, &trees)).collect();
    let known: Vec<_> = trees.iter().map(|tree| tree.version).collect();
    fs::create_dir_all(dir)?;
    let file = NamedTempFile::new_in(dir)?;
    KernelDb::create(file.path(), now(), &known, &files, &cves)?;
    file.persist(dir.join(KERNEL_FILE))
        .map_err(|error| FeedError::Io(error.error))?;
    let mapped = files.iter().filter(|file| !file.ways.is_empty()).count();
    Ok(format!(
        "Kernel: {} vulnerabilities in {} source files, {mapped} with known build options",
        cves.len(),
        files.len()
    ))
}

/// Collects how a file is built in all versions. A version whose build files
/// are unclear counts as not looked at.
fn locate(path: String, trees: &[Tree]) -> SourceFile {
    let mut ways: BTreeMap<Way, Vec<Version>> = BTreeMap::new();
    for tree in trees.iter().filter(|tree| tree.files.contains(&path)) {
        for way in tree.build.ways(&path) {
            ways.entry(way).or_default().push(tree.version);
        }
    }
    SourceFile {
        path,
        ways: ways.into_iter().collect(),
    }
}

fn read_tree(source: &Path) -> Result<Tree, FeedError> {
    let failed = |what: &str| FeedError::Invalid(format!("{}: {what}", source.display()));
    let mut archive = tar::Archive::new(GzDecoder::new(BufReader::new(File::open(source)?)));
    let mut version = None;
    let mut files = BTreeSet::new();
    let mut build = BuildFiles::default();
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        // Everything is in a folder such as `linux-6.12`.
        let Some((top, path)) = path.split_once('/') else {
            continue;
        };
        version = version.or_else(|| Version::parse(top.strip_prefix("linux-")?));
        let name = path.rsplit('/').next().unwrap_or(path);
        if ["Makefile", "Kbuild"].contains(&name) {
            let mut content = Vec::new();
            let path = path.to_owned();
            entry.take(MAX_BUILD_FILE).read_to_end(&mut content)?;
            build.add(&path, &String::from_utf8_lossy(&content));
        } else if [".c", ".S", ".rs"]
            .iter()
            .any(|extension| name.ends_with(extension))
        {
            files.insert(path.to_owned());
        }
    }
    build.finish();
    let version = version.ok_or_else(|| failed("not a kernel source archive"))?;
    if files.is_empty() {
        return Err(failed("no source files"));
    }
    Ok(Tree {
        version,
        files,
        build,
    })
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    fn archive(path: &Path, top: &str, files: &[(&str, &str)]) {
        let mut builder = tar::Builder::new(GzEncoder::new(
            File::create(path).unwrap(),
            Compression::fast(),
        ));
        for (name, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            builder
                .append_data(&mut header, format!("{top}/{name}"), content.as_bytes())
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[test]
    fn combines_versions() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        archive(
            &path("old.tar.gz"),
            "linux-5.10",
            &[
                ("Kbuild", "obj-y += fs/\n"),
                ("fs/Makefile", "obj-$(CONFIG_OLD) += a.o\n"),
                ("fs/a.c", ""),
            ],
        );
        archive(
            &path("new.tar.gz"),
            "linux-6.12",
            &[
                ("Kbuild", "obj-y += fs/\n"),
                ("fs/Makefile", "obj-$(CONFIG_NEW) += a.o b.o\n"),
                ("fs/a.c", ""),
                ("fs/b.c", ""),
            ],
        );
        fs::create_dir_all(path("records/2024")).unwrap();
        let record = r#"{"cveMetadata": {"cveId": "CVE-2024-1"}, "containers": {"cna": {"affected": [
            {"programFiles": ["fs/a.c", "fs/b.c"]}, {"programFiles": ["fs/a.c", "include/x.h"]}]}}}"#;
        fs::write(path("records/2024/CVE-2024-1.json"), record).unwrap();
        fs::write(path("records/2024/CVE-2024-1.sha1"), "x").unwrap();

        let sources = [path("new.tar.gz"), path("old.tar.gz")];
        build_kernel(&path("db"), &path("records"), &sources).unwrap();
        let db = KernelDb::open(&path("db/kernel.db")).unwrap();
        let files: Vec<_> = db
            .files("CVE-2024-1")
            .unwrap()
            .into_iter()
            .map(|file| {
                let versions = |known: &[Version]| {
                    known
                        .iter()
                        .map(Version::to_string)
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                let option = |way: &Way| way.options.first().cloned().unwrap_or_default();
                let ways: Vec<_> = file
                    .ways
                    .iter()
                    .map(|(w, known)| option(w) + " " + &versions(known))
                    .collect();
                (file.path, ways.join(", "))
            })
            .collect();
        let expected = [
            ("fs/a.c", "NEW 6.12, OLD 5.10"),
            ("fs/b.c", "NEW 6.12"),
            ("include/x.h", ""),
        ];
        assert_eq!(
            files,
            expected.map(|(path, ways)| (path.to_owned(), ways.to_owned()))
        );

        assert!(build_kernel(&path("db"), &path("db"), &sources).is_err());
        assert!(build_kernel(&path("db"), &path("records"), &[path("missing")]).is_err());
    }
}
