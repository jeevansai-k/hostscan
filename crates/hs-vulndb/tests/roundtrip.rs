//! Writes a database, changes it and reads it back.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use hs_types::{Advisory, AdvisoryStore, Affected, NameKind, Severity, VersionRange};
use hs_vulndb::{Db, FeedFile, Meta, Writer};

fn range(introduced: Option<&str>, fixed: Option<&str>) -> VersionRange {
    let owned = |v: Option<&str>| v.map(str::to_owned);
    VersionRange {
        introduced: owned(introduced),
        fixed: owned(fixed),
        last_affected: None,
    }
}

fn affected(package: &str, ranges: Vec<VersionRange>, versions: &[&str]) -> Affected {
    Affected {
        ecosystem: "Debian:12".to_owned(),
        name: package.to_owned(),
        name_kind: NameKind::Binary,
        module_stream: Some("nodejs:20".to_owned()),
        ranges,
        versions: versions.iter().map(|v| (*v).to_owned()).collect(),
        urgency: Some("low".to_owned()),
        note: Some("Will not fix".to_owned()),
    }
}

fn advisory(id: &str, affected: Vec<Affected>) -> Advisory {
    Advisory {
        native_id: id.to_owned(),
        cves: vec!["CVE-1".to_owned(), "CVE-2".to_owned()],
        severity: Severity {
            vendor: Some("high".to_owned()),
            cvss_vector: None,
        },
        affected,
    }
}

fn meta() -> Meta {
    Meta {
        source: "Debian".to_owned(),
        url: "test".to_owned(),
        checked_at: 7,
        skipped_files: 1,
    }
}

fn build(path: &Path, advisories: Vec<Advisory>) {
    let mut writer = Writer::create(path).unwrap();
    writer.apply(&[], advisories).unwrap();
    let file = FeedFile {
        name: "A.json".to_owned(),
        crc32: u32::MAX,
        size: 5,
    };
    writer.finish(&meta(), &[file]).unwrap();
}

#[test]
fn returns_what_was_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.db");
    let two = vec![range(None, Some("1.0")), range(Some("2.0"), None)];
    let original = vec![
        advisory("A", vec![affected("openssl", two, &["0.5"])]),
        advisory("B", vec![affected("openssl", vec![], &["3.0", "3.1"])]),
    ];
    let other = advisory("C", vec![affected("zlib", vec![range(None, None)], &[])]);
    build(&path, [original.clone(), vec![other]].concat());

    let db = Db::open(&path).unwrap();
    // Two ranges come back as two entries that mean the same.
    let mut expected = original;
    let first = &mut expected[0].affected;
    let second = Affected {
        ranges: vec![first[0].ranges.remove(1)],
        versions: vec![],
        ..first[0].clone()
    };
    first.push(second);
    assert_eq!(db.lookup("Debian:12", "openssl").unwrap(), expected);
    assert_eq!(db.lookup("Debian:12", "zlib").unwrap().len(), 1);
    assert_eq!(db.lookup("Debian:12", "missing").unwrap(), []);
    assert_eq!(db.lookup("Debian:13", "openssl").unwrap(), []);
    assert_eq!(db.name_kind("Debian:12").unwrap(), Some(NameKind::Binary));
    assert_eq!(db.name_kind("Debian:13").unwrap(), None);
    assert_eq!(db.meta().unwrap(), meta());
    assert_eq!(db.feed_files().unwrap()[0].crc32, u32::MAX);
}

#[test]
fn replaces_changed_advisories() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.db");
    let entry = |fixed| affected("openssl", vec![range(None, Some(fixed))], &[]);
    build(
        &path,
        vec![
            advisory("A", vec![entry("1")]),
            advisory("B", vec![entry("1")]),
        ],
    );

    let mut writer = Writer::open(&path).unwrap();
    let gone = ["A", "B", "never-existed"].map(str::to_owned);
    writer
        .apply(&gone, vec![advisory("A", vec![entry("2")])])
        .unwrap();
    // A duplicate is a mistake and must not pass silently.
    assert!(
        writer
            .apply(&[], vec![advisory("A", vec![entry("3")])])
            .is_err()
    );
    writer.finish(&meta(), &[]).unwrap();

    let db = Db::open(&path).unwrap();
    assert_eq!(
        db.lookup("Debian:12", "openssl").unwrap(),
        [advisory("A", vec![entry("2")])]
    );
    assert_eq!(db.advisory_count().unwrap(), 1);
}

#[test]
fn rejects_other_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.db");
    assert!(Db::open(&path).is_err());
    std::fs::write(&path, "not a database").unwrap();
    assert!(Db::open(&path).is_err());
    std::fs::write(&path, "").unwrap();
    assert!(
        Db::open(&path)
            .unwrap_err()
            .to_string()
            .contains("not a hostscan database")
    );
}
