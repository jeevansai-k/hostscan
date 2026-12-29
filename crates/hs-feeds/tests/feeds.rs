//! Parses records and builds databases from small local feeds.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::indexing_slicing, clippy::unwrap_used)]

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use hs_feeds::{Feed, FeedError, Options, Skipped, Summary, parse_osv, update};
use hs_types::{AdvisoryStore, NameKind, VersionRange};
use hs_vulndb::Db;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// A record with the parts that matter filled in.
fn record(id: &str, fields: &str, ecosystem: &str, events: &str) -> String {
    format!(
        r#"{{"id":"{id}","schema_version":"1.7.0"{fields},"affected":[{{
            "package":{{"ecosystem":"{ecosystem}","name":"openssl","purl":"x"}},
            "ranges":[{{"type":"ECOSYSTEM","events":[{events}]}}],
            "versions":["1.0-1","1.0-3","not a version"],
            "ecosystem_specific":{{"urgency":"low","binaries":[{{"binary_name":"libssl3"}}]}}}}]}}"#
    )
}

const RANGE: &str = r#"{"introduced":"0"},{"fixed":"1.0-2"}"#;

#[test]
fn converts_a_record() {
    let fields = r#","upstream":["CVE-2024-2"],"severity":[{"type":"CVSS_V3","score":"V3"},{"type":"Ubuntu","score":"low"}]"#;
    let advisory =
        parse_osv(record("UBUNTU-CVE-2024-1", fields, "Ubuntu:24.04:LTS", RANGE).as_bytes())
            .unwrap();
    // The record's own CVE, not the related ones.
    assert_eq!(advisory.cves, ["CVE-2024-1"]);
    assert_eq!(advisory.severity.vendor.as_deref(), Some("low"));
    assert_eq!(advisory.severity.cvss_vector.as_deref(), Some("V3"));
    let affected = &advisory.affected[0];
    assert_eq!(
        affected.ranges,
        [VersionRange {
            introduced: None,
            fixed: Some("1.0-2".to_owned()),
            last_affected: None
        }]
    );
    // Only what the range does not say already.
    assert_eq!(affected.versions, ["1.0-3", "not a version"]);
    assert_eq!(affected.urgency.as_deref(), Some("low"));
}

#[test]
fn finds_the_cves_of_a_notice() {
    let cves = |fields: &str| {
        parse_osv(record("USN-1-1", fields, "Ubuntu:24.04:LTS", RANGE).as_bytes())
            .unwrap()
            .cves
    };
    assert_eq!(
        cves(r#","upstream":["CVE-2","CVE-1","CVE-2"],"related":["CVE-9"]"#),
        ["CVE-1", "CVE-2"]
    );
    assert_eq!(cves(r#","related":["UBUNTU-CVE-3","USN-4"]"#), ["CVE-3"]);
    assert_eq!(cves(""), [""; 0]);
}

#[test]
fn drops_routine_notices_but_keeps_vulnerabilities_without_a_cve() {
    let kept = |id: &str, summary: &str, more: &str| {
        let fields = format!(r#","summary":"{summary}"{more}"#);
        parse_osv(record(id, &fields, "Debian:12", RANGE).as_bytes()).is_ok()
    };
    assert!(!kept("DLA-4792-1", "tzdata - new timezone database", ""));
    assert!(!kept("USN-7412-2", "gnupg2 regression", ""));
    assert!(kept("USN-8625-1", "openssl vulnerability", ""));
    assert!(kept("DLA-4783-1", "xz-utils - security update", ""));
    // With a CVE it counts, whatever the title says.
    assert!(kept("USN-1-2", "x regression", r#","upstream":["CVE-1"]"#));
}

#[test]
fn accepts_a_rating_without_a_type() {
    let fields = r#","severity":[{"type":"CVSS_V4","score":"V4"},{"score":"medium"}]"#;
    let severity = parse_osv(record("UBUNTU-CVE-1", fields, "Ubuntu:24.04:LTS", RANGE).as_bytes())
        .unwrap()
        .severity;
    assert_eq!(
        (severity.vendor.as_deref(), severity.cvss_vector.as_deref()),
        (Some("medium"), Some("V4"))
    );
}

#[test]
fn unifies_release_names() {
    let name = |ecosystem: &str| {
        parse_osv(record("USN-1", "", ecosystem, RANGE).as_bytes())
            .map(|a| a.affected[0].ecosystem.clone())
    };
    assert_eq!(name("Debian:12").unwrap(), "Debian:12");
    assert_eq!(name("Ubuntu:26.04").unwrap(), "Ubuntu:26.04:LTS");
    assert_eq!(name("Ubuntu:25.10").unwrap(), "Ubuntu:25.10");
    assert_eq!(
        name("Ubuntu:Pro:24.04:LTS").unwrap(),
        "Ubuntu:Pro:24.04:LTS"
    );
    for other in [
        "Ubuntu:Pro:FIPS-updates:24.04:LTS",
        "Ubuntu:Pro:24.04:LTS:Realtime:Kernel",
        "Rocky Linux:8",
    ] {
        assert_eq!(name(other), Err(Skipped::NotRelevant), "{other}");
    }
    assert!(matches!(name("Ubuntu:Snappy:1"), Err(Skipped::Invalid(_))));
}

#[test]
fn reads_every_kind_of_range() {
    let ranges = |events: &str| {
        parse_osv(record("USN-1", "", "Debian:12", events).as_bytes()).map(|a| {
            let text = |v: &Option<String>| v.clone().unwrap_or_default();
            a.affected[0]
                .ranges
                .iter()
                .map(|r| [text(&r.introduced), text(&r.fixed), text(&r.last_affected)].join("|"))
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(ranges(r#"{"introduced":"0"}"#).unwrap(), ["||"]);
    assert_eq!(
        ranges(r#"{"introduced":"1"},{"last_affected":"2"}"#).unwrap(),
        ["1||2"]
    );
    assert_eq!(
        ranges(r#"{"introduced":"1"},{"fixed":"2"},{"introduced":"3"}"#).unwrap(),
        ["1|2|", "3||"]
    );
    for bad in [
        r#"{"fixed":"2"}"#,
        r#"{"introduced":"1"},{"limit":"2"}"#,
        r#"{"surprise":"1"}"#,
    ] {
        assert!(matches!(ranges(bad), Err(Skipped::Invalid(_))), "{bad}");
    }
}

#[test]
fn skips_what_the_scanner_cannot_use() {
    let withdrawn = record(
        "USN-1",
        r#","withdrawn":"2024-01-01T00:00:00Z""#,
        "Debian:12",
        RANGE,
    );
    let livepatch = record("LSN-1", "", "Ubuntu:24.04:LTS", RANGE);
    let no_package =
        r#"{"id":"CVE-1","affected":[{"ranges":[{"type":"GIT","events":[{"introduced":"a"}]}]}]}"#;
    for json in [
        withdrawn.as_str(),
        &livepatch,
        no_package,
        r#"{"id":"CVE-1"}"#,
    ] {
        assert_eq!(
            parse_osv(json.as_bytes()),
            Err(Skipped::NotRelevant),
            "{json}"
        );
    }
    for json in ["", "[]", "{}", r#"{"id":1}"#, "\u{0}"] {
        assert!(
            matches!(parse_osv(json.as_bytes()), Err(Skipped::Invalid(_))),
            "{json}"
        );
    }
}

fn feed(dir: &Path, files: &[(&str, &str)]) -> Options {
    let path = dir.join("feed.zip");
    let mut zip = ZipWriter::new(File::create(&path).unwrap());
    for (name, content) in files {
        zip.start_file(format!("{name}.json"), SimpleFileOptions::default())
            .unwrap();
        zip.write_all(content.as_bytes()).unwrap();
    }
    zip.finish().unwrap();
    Options {
        dump: Some(path),
        full: false,
    }
}

fn debian(id: &str, fixed: &str) -> String {
    record(
        id,
        "",
        "Debian:12",
        &format!(r#"{{"introduced":"0"}},{{"fixed":"{fixed}"}}"#),
    )
}

fn run(dir: &Path, options: &Options) -> Result<Summary, FeedError> {
    update(Feed::Debian, dir, options, &|_| {})
}

fn fixes(dir: &Path) -> Vec<(String, String)> {
    let found = Db::open(&dir.join("debian.db"))
        .unwrap()
        .lookup("Debian:12", "openssl")
        .unwrap();
    let mut fixes: Vec<_> = found
        .into_iter()
        .map(|a| (a.native_id, a.affected[0].ranges[0].fixed.clone().unwrap()))
        .collect();
    fixes.sort();
    fixes
}

#[test]
fn applies_only_what_changed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let owned = |list: &[(&str, &str)]| -> Vec<(String, String)> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    };
    let (one, two, three) = (
        debian("DEBIAN-CVE-1", "1"),
        debian("DEBIAN-CVE-2", "1"),
        debian("DEBIAN-CVE-3", "1"),
    );
    let first = feed(
        dir,
        &[
            ("DEBIAN-CVE-1", &one),
            ("DEBIAN-CVE-2", &two),
            ("DEBIAN-CVE-3", &three),
        ],
    );
    assert_eq!(run(dir, &first).unwrap().changed, 3);

    // Unchanged.
    let summary = run(dir, &first).unwrap();
    assert_eq!(
        (summary.changed, summary.removed, summary.advisories),
        (0, 0, 3)
    );

    // One changed, one new, none removed.
    let (new_two, four) = (debian("DEBIAN-CVE-2", "9"), debian("DEBIAN-CVE-4", "1"));
    let second = feed(
        dir,
        &[
            ("DEBIAN-CVE-1", &one),
            ("DEBIAN-CVE-2", &new_two),
            ("DEBIAN-CVE-3", &three),
            ("DEBIAN-CVE-4", &four),
        ],
    );
    let summary = run(dir, &second).unwrap();
    assert_eq!(
        (summary.changed, summary.removed, summary.advisories),
        (2, 0, 4)
    );
    let expected = owned(&[
        ("DEBIAN-CVE-1", "1"),
        ("DEBIAN-CVE-2", "9"),
        ("DEBIAN-CVE-3", "1"),
        ("DEBIAN-CVE-4", "1"),
    ]);
    assert_eq!(fixes(dir), expected);

    // A rebuild from scratch gives the same result.
    run(
        dir,
        &Options {
            full: true,
            ..second
        },
    )
    .unwrap();
    assert_eq!(fixes(dir), expected);
    let db = Db::open(&dir.join("debian.db")).unwrap();
    assert!(
        db.has_record("Debian:12", "CVE-4").unwrap()
            && !db.has_record("Debian:12", "CVE-5").unwrap()
    );
}

#[test]
fn removes_withdrawn_and_deleted_records() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let records: Vec<_> = (0..20)
        .map(|n| {
            (
                format!("DEBIAN-CVE-{n:02}"),
                debian(&format!("DEBIAN-CVE-{n:02}"), "1"),
            )
        })
        .collect();
    let mut files: Vec<(&str, &str)> = records
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    run(dir, &feed(dir, &files)).unwrap();

    let withdrawn = record(
        "DEBIAN-CVE-00",
        r#","withdrawn":"2024-01-01T00:00:00Z""#,
        "Debian:12",
        RANGE,
    );
    files[0].1 = &withdrawn;
    files.pop();
    let summary = run(dir, &feed(dir, &files)).unwrap();
    assert_eq!(
        (summary.changed, summary.removed, summary.advisories),
        (1, 1, 18)
    );
}

#[test]
fn a_bad_feed_leaves_the_old_database_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let records: Vec<_> = (0..20)
        .map(|n| debian(&format!("DEBIAN-CVE-{n:02}"), "1"))
        .collect();
    let names: Vec<_> = (0..20).map(|n| format!("DEBIAN-CVE-{n:02}")).collect();
    let files: Vec<(&str, &str)> = names
        .iter()
        .map(String::as_str)
        .zip(records.iter().map(String::as_str))
        .collect();
    run(dir, &feed(dir, &files)).unwrap();
    let before = fixes(dir);

    let rejected = |options: &Options, reason: &str| {
        let error = run(dir, options).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert_eq!(fixes(dir), before);
        // No temporary files stay behind.
        let left = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap());
        assert!(
            left.into_iter()
                .all(|name| ["debian.db", "feed.zip"].contains(&name.as_str()))
        );
    };
    rejected(&feed(dir, &files[..10]), "only 10 advisories left of 20");
    rejected(&feed(dir, &[]), "advisories left");
    let mut broken = files.clone();
    (broken[0].1, broken[1].1) = ("{}", "{}");
    rejected(&feed(dir, &broken), "unusable");

    let mut bytes = std::fs::read(dir.join("feed.zip")).unwrap();
    bytes.truncate(bytes.len() / 2);
    std::fs::write(dir.join("feed.zip"), bytes).unwrap();
    rejected(
        &Options {
            dump: Some(dir.join("feed.zip")),
            full: false,
        },
        "rejected",
    );
    rejected(
        &Options {
            dump: Some(PathBuf::from("/nonexistent")),
            full: false,
        },
        "No such file",
    );
}

#[test]
fn one_unusable_file_is_reported_and_retried() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let good = debian("DEBIAN-CVE-1", "1");
    let options = feed(dir, &[("DEBIAN-CVE-1", &good), ("DEBIAN-CVE-2", "{}")]);
    let summary = run(dir, &options).unwrap();
    assert!(
        summary.problems[0].starts_with("DEBIAN-CVE-2.json: "),
        "{summary:?}"
    );
    assert_eq!(
        Db::open(&dir.join("debian.db"))
            .unwrap()
            .meta()
            .unwrap()
            .skipped_files,
        1
    );
    // Not recorded as done, so the next update looks at it again.
    assert_eq!(run(dir, &options).unwrap().changed, 1);
}

#[test]
fn reads_the_rhel_family() {
    let entry = |ecosystem: &str, fixed: &str| {
        format!(
            r#"{{"package":{{"ecosystem":"{ecosystem}","name":"nodejs"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}"#
        )
    };
    let parse = |id: &str, summary: &str, more: &str, entry: &str| {
        parse_osv(
            format!(r#"{{"id":"{id}","summary":"{summary}"{more},"affected":[{entry}]}}"#)
                .as_bytes(),
        )
    };
    let cve = r#","upstream":["CVE-2024-1"]"#;
    let modular = entry("Rocky Linux:9", "1:20.16.0-1.module+el9.4.0+1");
    let advisory = parse(
        "RLSA-2024:1",
        "Important: nodejs:20 security, and bug fix update",
        cve,
        &modular,
    )
    .unwrap();
    assert_eq!(
        advisory.affected[0].module_stream.as_deref(),
        Some("nodejs:20")
    );
    assert_eq!(advisory.affected[0].name_kind, NameKind::Binary);
    assert_eq!(advisory.severity.vendor.as_deref(), Some("Important"));
    // Without the stream, the versions cannot be compared safely.
    for summary in [
        "Important: nodejs security update",
        "Important: a:1 and b:2 security update",
    ] {
        assert!(
            matches!(
                parse("RLSA-2024:1", summary, cve, &modular),
                Err(Skipped::Invalid(_))
            ),
            "{summary}"
        );
    }

    let plain = entry("AlmaLinux:9", "1:16.20.0-1.el9");
    let advisory = parse(
        "ALSA-2024:1",
        "Moderate: nodejs security update",
        cve,
        &plain,
    )
    .unwrap();
    assert_eq!(advisory.affected[0].module_stream, None);
    // Bug fixes count only if they fix a vulnerability too.
    assert!(parse("ALBA-2024:1", "nodejs bug fix update", "", &plain).is_err());
    assert!(parse("ALBA-2024:1", "nodejs bug fix update", cve, &plain).is_ok());
    assert!(parse("ALSA-2024:1", "Low: nodejs security update", "", &plain).is_ok());
}

/// Alpine lists a fix again when a package was patched several times.
#[test]
fn the_first_of_several_fixes_counts() {
    let json = r#"{"id":"ALPINE-CVE-2024-1","affected":[{"package":{"ecosystem":"Alpine:v3.19","name":"openssl"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.1.4-r5"},{"fixed":"3.1.4-r2"},{"fixed":"3.1.4-r10"}]}],
        "versions":["3.1.4-r1","3.1.4-r2"]}]}"#;
    let advisory = parse_osv(json.as_bytes()).unwrap();
    assert_eq!(advisory.cves, ["CVE-2024-1"]);
    let affected = &advisory.affected[0];
    assert_eq!(affected.ranges.len(), 1);
    assert_eq!(affected.ranges[0].fixed.as_deref(), Some("3.1.4-r2"));
    assert_eq!(affected.versions, ["3.1.4-r2"]);
}
