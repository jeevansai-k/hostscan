//! Runs the real program on prepared directories.
//!
//! The fixtures are real advisories and package entries from the `debian:12.4`
//! image, plus the vulnerable OpenSSL that came before it.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::panic, clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use hs_feeds::{Feed, Options, update};
use hs_vulndb::{SIGNALS_FILE, Signals, SignalsMeta};
use serde_json::Value;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn database(dir: &Path) {
    let dump = dir.join("feed.zip");
    let mut zip = ZipWriter::new(fs::File::create(&dump).unwrap());
    for file in fs::read_dir(fixtures().join("feed")).unwrap() {
        let file = file.unwrap();
        zip.start_file(
            file.file_name().to_str().unwrap(),
            SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(&fs::read(file.path()).unwrap()).unwrap();
    }
    zip.finish().unwrap();
    update(
        Feed::Debian,
        dir,
        &Options {
            dump: Some(dump),
            full: false,
        },
        &|_| {},
    )
    .unwrap();
    signals(dir);
}

/// Signals under which CVE-2010-4756, which Debian calls unimportant, is
/// exploited, and CVE-2023-5363 is likely to be.
fn signals(dir: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let meta = SignalsMeta {
        checked_at: now,
        epss_version: "e".to_owned(),
        kev_version: "k".to_owned(),
    };
    let epss = [
        ("CVE-2023-5363".to_owned(), 0.5),
        ("CVE-2023-45853".to_owned(), 0.01),
    ];
    let kev = [("CVE-2010-4756".to_owned(), "2024-01-31".to_owned())];
    Signals::create(&dir.join(SIGNALS_FILE), &meta, &epss, &kev).unwrap();
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)))
}

fn scan(db: &Path, root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hostscan"))
        .args(["scan", "--root"])
        .arg(root)
        .arg("--db")
        .arg(db)
        .args(args)
        .output()
        .unwrap()
}

/// Set `UPDATE_GOLDEN=1` to rewrite the expected report, then review the change.
#[test]
fn matches_the_reviewed_report() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let output = scan(
        dir.path(),
        &fixtures().join("system"),
        &["--format", "json"],
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(&output);

    let path = fixtures().join("expected.json");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::write(&path, &output.stdout).unwrap();
    }
    let expected: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    for field in [
        "findings",
        "os",
        "installed_packages",
        "assessed_packages",
        "notes",
    ] {
        assert_eq!(report[field], expected[field], "{field}");
    }

    // The case from the plan: found through the source package, although the
    // advisory never mentions `libssl3`.
    let findings = report["findings"].as_array().unwrap();
    let openssl = findings
        .iter()
        .find(|f| f["id"] == "CVE-2023-5363")
        .unwrap();
    assert_eq!(openssl["binaries"], serde_json::json!(["libssl3"]));
    assert_eq!(openssl["status"]["fixed_in"], "3.0.11-1~deb12u2");
}

#[test]
fn exit_status_follows_the_threshold() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let root = fixtures().join("system");
    let code = |args: &[&str]| scan(dir.path(), &root, args).status.code();
    assert_eq!(code(&[]), Some(1));
    assert_eq!(code(&["--fail-on", "critical"]), Some(1));
    assert_eq!(code(&["--fail-on", "never"]), Some(0));
    assert_eq!(code(&["--fail-on", "nonsense"]), Some(2));
}

#[test]
fn incomplete_scans_do_not_look_clean() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    fs::write(root.join("var/lib/dpkg/status"), "").unwrap();

    fs::write(root.join("etc/os-release"), "ID=debian\nVERSION_ID=12\n").unwrap();
    let output = scan(dir.path(), &root, &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("hostscan-db update debian"));

    // Support for this release has ended.
    database(dir.path());
    fs::write(root.join("etc/os-release"), "ID=debian\nVERSION_ID=10\n").unwrap();
    let output = scan(dir.path(), &root, &[]);
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("no longer receives security updates")
    );

    fs::write(
        root.join("etc/os-release"),
        "ID=fedora\nPRETTY_NAME=Fedora\n",
    )
    .unwrap();
    let output = scan(dir.path(), &root, &[]);
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Fedora is not supported"));
}

#[test]
fn a_hostile_system_cannot_escape_or_control_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/lib")).unwrap();
    fs::write(
        root.join("etc/os-release"),
        "ID=debian\nVERSION_ID=12\nPRETTY_NAME=\"\x1b]0;owned\x07\u{9b}2J\u{7f}\"\n",
    )
    .unwrap();

    // Real packages exist, but only outside the root.
    symlink(
        fixtures().join("system/var/lib/dpkg"),
        root.join("var/lib/dpkg"),
    )
    .unwrap();
    let output = scan(dir.path(), &root, &[]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    fs::remove_file(root.join("var/lib/dpkg")).unwrap();
    fs::create_dir(root.join("var/lib/dpkg")).unwrap();
    let status = "Package: evil\x1b[2J\nStatus: install ok installed\nVersion: 1 \x1b[31m\nSource: openssl\n\n";
    fs::write(root.join("var/lib/dpkg/status"), status).unwrap();
    for args in [&[][..], &["--all"], &["--format", "json"]] {
        let output = scan(dir.path(), &root, args);
        let control = output
            .stdout
            .iter()
            .find(|c| c.is_ascii_control() && **c != b'\n');
        assert_eq!(control, None, "{args:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains('\u{9b}'), "{args:?}");
        assert_eq!(
            output.status.code(),
            Some(3),
            "an unreadable version is not safe"
        );
    }
}

#[test]
fn the_report_file_is_private_and_does_not_follow_links() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let victim = dir.path().join("victim");
    fs::write(&victim, "untouched").unwrap();
    let report = dir.path().join("report.json");
    symlink(&victim, &report).unwrap();

    let args = ["--format", "json", "--output", report.to_str().unwrap()];
    assert_eq!(
        scan(dir.path(), &fixtures().join("system"), &args)
            .status
            .code(),
        Some(1)
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    let metadata = fs::symlink_metadata(&report).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}

#[test]
fn exploited_vulnerabilities_come_first() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let root = fixtures().join("system");
    let report = json(&scan(dir.path(), &root, &["--format", "json"]));
    let order: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["id"].as_str().unwrap(),
                f["priority"]["tier"].as_str().unwrap(),
            )
        })
        .collect();
    let expected = [
        ("CVE-2010-4756", "act_now"),
        ("CVE-2023-5363", "high"),
        ("CVE-2023-45853", "low"),
    ];
    assert_eq!(order, expected);

    // Without this data the scan still works, but says what is missing.
    fs::remove_file(dir.path().join(SIGNALS_FILE)).unwrap();
    let report = json(&scan(dir.path(), &root, &["--format", "json"]));
    assert_eq!(report["gaps"], serde_json::json!([{"gap": "no_signals"}]));
}

#[test]
fn exceptions_hide_findings_until_they_expire() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let root = fixtures().join("system");
    let file = dir.path().join("exceptions.toml");
    let entry = |id: &str, package: &str, expires: &str| {
        format!(
            "[[suppress]]\nid = \"{id}\"\npackage = \"{package}\"\njustification = \"risk_accepted\"\nreason = \"test\"\nauthor = \"me\"\nexpires = \"{expires}\"\n"
        )
    };
    let hidden = |expires: &str| {
        let entries = [
            ("CVE-2010-4756", "glibc"),
            ("CVE-2023-5363", "openssl"),
            ("CVE-2023-45853", "zlib"),
        ];
        let text: String = entries
            .iter()
            .map(|(id, package)| entry(id, package, expires))
            .collect();
        fs::write(&file, format!("schema = 1\n{text}")).unwrap();
        let output = scan(
            dir.path(),
            &root,
            &["--format", "json", "--suppress", file.to_str().unwrap()],
        );
        let report = json(&output);
        let findings = report["findings"].as_array().unwrap();
        // They stay in the report either way.
        assert_eq!(findings.len(), 3);
        let count = findings
            .iter()
            .filter(|f| !f["suppressed_by"].is_null())
            .count();
        (
            count,
            output.status.code(),
            report["notes"].to_string().contains("expired"),
        )
    };
    assert_eq!(hidden("2999-12-31"), (3, Some(0), false));
    assert_eq!(hidden("2020-12-31"), (0, Some(1), true));

    // A mistake in the file stops the scan.
    fs::write(&file, "schema = 1\n[[suppress]]\nid = \"CVE-2010-4756\"\n").unwrap();
    let output = scan(dir.path(), &root, &["--suppress", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());

    let vex = dir.path().join("vex.json");
    fs::write(&vex, r#"{"author":"Debian","statements":[{"vulnerability":{"name":"CVE-2023-45853"},"products":[{"@id":"pkg:deb/debian/zlib?distro=bookworm"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}"#).unwrap();
    let report = json(&scan(
        dir.path(),
        &root,
        &["--format", "json", "--vex", vex.to_str().unwrap()],
    ));
    let zlib = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["source_package"] == "zlib");
    assert_eq!(
        zlib.unwrap()["suppressed_by"],
        "VEX: Debian says not affected: vulnerable code not present"
    );
}

/// The desktop app asks for a password once, so it needs both at once.
#[test]
fn scans_and_audits_together() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let system = fixtures().join("system");
    let both = scan(dir.path(), &system, &["--format", "json", "--with-audit"]);
    let both = json(&both);
    let alone = json(&scan(dir.path(), &system, &["--format", "json"]));
    assert_eq!(both["scan"], alone);
    assert_eq!(both["audit"], json(&audit(&system, &["--format", "json"])));
    let table = scan(dir.path(), &system, &["--format", "table", "--with-audit"]);
    assert_eq!(table.status.code(), Some(2));
}

fn audit(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hostscan"))
        .args(["audit", "--root"])
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn audits_a_mounted_system() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("etc/ssh")).unwrap();
    fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    fs::write(root.join("etc/os-release"), "ID=debian\nVERSION_ID=12\n").unwrap();
    fs::write(root.join("var/lib/dpkg/status"), "").unwrap();
    fs::write(root.join("etc/ssh/sshd_config"), "PermitRootLogin yes\n").unwrap();

    let output = audit(root, &["--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    let report = json(&output);
    let result = |id: &str| {
        report["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(result("ssh-root-login")["outcome"], "fail");
    assert_eq!(
        result("ssh-root-login")["detail"],
        "PermitRootLogin yes (/etc/ssh/sshd_config:1)"
    );
    // The kernel that is running belongs to another system.
    assert_eq!(result("kernel-pointer-hiding")["outcome"], "not_applicable");

    // Custom rules replace the built-in ones.
    let rules = root.join("rules.toml");
    fs::write(&rules, "schema = 1").unwrap();
    assert_eq!(
        audit(root, &["--rules", rules.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    fs::write(&rules, "schema = 9").unwrap();
    assert_eq!(
        audit(root, &["--rules", rules.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
}

/// One broken entry must not hide the rest, or use up the memory.
#[test]
fn very_long_entries_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    database(dir.path());
    let root = dir.path().join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
    fs::write(root.join("etc/os-release"), "ID=debian\nVERSION_ID=12\n").unwrap();
    let entry = |version: &str| {
        format!("Package: openssl\nStatus: install ok installed\nVersion: {version}\n\n")
    };
    let status = entry("3.0.11-1~deb12u1") + &entry(&"1".repeat(70_000));
    fs::write(root.join("var/lib/dpkg/status"), status).unwrap();
    let output = scan(dir.path(), &root, &["--all"]);
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("the entry of openssl is too long"), "{text}");
}

/// Any program can open the password window of the desktop app, so that command
/// must not take the options of a scan.
#[test]
fn the_desktop_check_takes_a_folder_only() {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("report");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hostscan"))
            .arg("desktop-check")
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap()
    };
    let db = dir.path().to_str().unwrap();
    for args in [
        &[][..],
        &[db, "--output", "report"],
        &["--output=report"],
        &["--root=/tmp"],
        &["--help"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(!report.exists());
}

/// The worker needs its parent. Alone it must fail, not run without a sandbox.
#[test]
fn the_worker_does_not_run_alone() {
    let output = Command::new(env!("CARGO_BIN_EXE_hostscan"))
        .args(["__worker", "audit", "--root", "/nonexistent"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
