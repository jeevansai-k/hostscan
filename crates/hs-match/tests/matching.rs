//! Matching rules, checked against situations found in the real feeds.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::unwrap_used)]

use hs_match::{Assessment, match_all};
use hs_types::{
    Advisory, AdvisoryStore, Affected, Channel, Confidence, CoverageGap, Inventory, NameKind, Os,
    Package, Provenance, Rating, RunningKernel, Scheme, Severity, Status, StoreError, VersionRange,
};

const NOBLE: &str = "Ubuntu:24.04:LTS";
const PRO: &str = "Ubuntu:Pro:24.04:LTS";
const BOOKWORM: &str = "Debian:12";
const RHEL: &str = "Red Hat:9";
const RHEL_MINOR: &str = "Red Hat:9.4";
const ALPINE: &str = "Alpine:v3.19";
const ROCKY: &str = "Rocky Linux:9";

struct Store(Vec<Advisory>);

impl AdvisoryStore for Store {
    fn name_kind(&self, ecosystem: &str) -> Result<Option<NameKind>, StoreError> {
        Ok(match ecosystem {
            NOBLE | BOOKWORM | ALPINE => Some(NameKind::Source),
            RHEL | ROCKY => Some(NameKind::Binary),
            _ => None,
        })
    }

    fn has_record(&self, _: &str, cve: &str) -> Result<bool, StoreError> {
        Ok(self
            .0
            .iter()
            .any(|a| a.native_id.ends_with(&format!("-{cve}"))))
    }

    fn lookup(&self, ecosystem: &str, name: &str) -> Result<Vec<Advisory>, StoreError> {
        let mut found = self.0.clone();
        for advisory in &mut found {
            advisory
                .affected
                .retain(|a| a.ecosystem == ecosystem && a.name == name);
        }
        found.retain(|advisory| !advisory.affected.is_empty());
        Ok(found)
    }
}

/// An advisory about `CVE-1`. An empty `fixed` means there is no fix.
fn advisory(id: &str, ecosystem: &str, package: &str, fixed: &str) -> Advisory {
    let fixed = (!fixed.is_empty()).then(|| fixed.to_owned());
    Advisory {
        native_id: id.to_owned(),
        cves: vec!["CVE-1".to_owned()],
        severity: Severity::default(),
        affected: vec![Affected {
            ecosystem: ecosystem.to_owned(),
            name: package.to_owned(),
            name_kind: NameKind::Source,
            module_stream: None,
            ranges: vec![VersionRange {
                introduced: None,
                fixed,
                last_affected: None,
            }],
            versions: vec![],
            urgency: None,
            note: None,
        }],
    }
}

fn package(ecosystem: &str, name: &str, source: &str, version: &str) -> Package {
    Package {
        scheme: Scheme::Deb,
        name: name.to_owned(),
        version: version.to_owned(),
        arch: "amd64".to_owned(),
        source_name: source.to_owned(),
        source_version: version.to_owned(),
        module_stream: None,
        provenance: Provenance::Distro {
            ecosystem: ecosystem.to_owned(),
        },
        provenance_confidence: Confidence::High,
    }
}

fn scan(
    ecosystem: &str,
    packages: Vec<Package>,
    running: Option<Option<usize>>,
    advisories: Vec<Advisory>,
) -> Assessment {
    let inventory = Inventory {
        os: Os {
            name: "test".to_owned(),
            ecosystem: Some(ecosystem.to_owned()),
            codename: String::new(),
            minor_ecosystem: (ecosystem == RHEL).then(|| RHEL_MINOR.to_owned()),
        },
        packages,
        running_kernel: running.map(|package| RunningKernel {
            release: "1".to_owned(),
            package,
            ..RunningKernel::default()
        }),
        ..Inventory::default()
    };
    match_all(&inventory, &Store(advisories)).unwrap()
}

fn statuses(result: &Assessment) -> Vec<(&str, &Status)> {
    result
        .findings
        .iter()
        .map(|f| (f.id.as_str(), &f.status))
        .collect()
}

fn fixed(version: &str, channel: Channel) -> Status {
    Status::Affected {
        fixed_in: version.to_owned(),
        channel,
    }
}

#[test]
fn finds_binaries_through_their_source_package() {
    let installed = vec![
        package(BOOKWORM, "libssl3", "openssl", "3.0.11-1~deb12u1"),
        package(BOOKWORM, "openssl", "openssl", "3.0.11-1~deb12u1"),
    ];
    let feed = advisory("DEBIAN-CVE-1", BOOKWORM, "openssl", "3.0.11-1~deb12u2");
    let result = scan(BOOKWORM, installed, None, vec![feed.clone()]);
    assert_eq!(
        statuses(&result),
        [("CVE-1", &fixed("3.0.11-1~deb12u2", Channel::Standard))]
    );
    assert_eq!(result.findings[0].binaries, ["libssl3", "openssl"]);
    assert_eq!(result.assessed_packages, 2);

    let patched = vec![package(BOOKWORM, "libssl3", "openssl", "3.0.11-1~deb12u2")];
    assert_eq!(scan(BOOKWORM, patched, None, vec![feed]).findings, []);
}

/// Each case gives the installed version, the advisories, and what to expect.
#[test]
fn combines_records_notices_and_pro_fixes() {
    let record = |ecosystem, fixed| advisory("UBUNTU-CVE-1", ecosystem, "p", fixed);
    let notice = |ecosystem, fixed| advisory("USN-1-1", ecosystem, "p", fixed);
    let (standard, pro) = (Channel::Standard, Channel::UbuntuPro);
    use Confidence::{High, Low, Medium};
    let cases = [
        (
            "only listed under Pro, with a fix",
            "1",
            vec![record(PRO, "2+esm1")],
            Some((fixed("2+esm1", pro), High)),
        ),
        (
            "only listed under Pro, no fix",
            "1",
            vec![record(PRO, "")],
            Some((Status::AffectedNoFix, High)),
        ),
        (
            "Pro fix is installed",
            "2+esm1",
            vec![record(PRO, "2+esm1")],
            None,
        ),
        (
            "Pro has a fix, standard does not",
            "1",
            vec![record(NOBLE, ""), record(PRO, "2+esm1")],
            Some((fixed("2+esm1", pro), High)),
        ),
        (
            "same, and the Pro fix is installed",
            "2+esm1",
            vec![record(NOBLE, ""), record(PRO, "2+esm1")],
            None,
        ),
        (
            "a standard build does not contain a Pro fix, even with a higher version",
            "3",
            vec![record(PRO, "2+esm1")],
            Some((fixed("2+esm1", pro), High)),
        ),
        (
            "same, and the standard record has no fix",
            "3",
            vec![record(NOBLE, ""), record(PRO, "2+esm1")],
            Some((fixed("2+esm1", pro), High)),
        ),
        (
            "a later standard fix counts for a standard build",
            "3",
            vec![record(NOBLE, "3"), record(PRO, "2+esm1")],
            None,
        ),
        (
            "standard fix wins over Pro",
            "1",
            vec![record(NOBLE, "3"), record(PRO, "2~esm1")],
            Some((fixed("3", standard), High)),
        ),
        (
            "a later notice does not override the record",
            "2",
            vec![record(NOBLE, "2"), notice(NOBLE, "3")],
            None,
        ),
        (
            "record needs a later fix than the notice",
            "2",
            vec![record(NOBLE, "3"), notice(NOBLE, "2")],
            Some((fixed("3", standard), Low)),
        ),
        (
            "record has no fix, notice does",
            "1",
            vec![record(NOBLE, ""), notice(NOBLE, "2")],
            Some((fixed("2", standard), Medium)),
        ),
        (
            "same, and that fix is installed",
            "2",
            vec![record(NOBLE, ""), notice(NOBLE, "2")],
            Some((Status::AffectedNoFix, Low)),
        ),
        (
            "only a notice",
            "1",
            vec![notice(NOBLE, "2")],
            Some((fixed("2", standard), Medium)),
        ),
    ];
    for (name, version, feed, expected) in cases {
        let result = scan(NOBLE, vec![package(NOBLE, "p", "p", version)], None, feed);
        let found = result
            .findings
            .first()
            .map(|f| (f.status.clone(), f.confidence));
        assert_eq!(found, expected, "{name}");
        assert!(result.findings.len() <= 1, "{name}");
    }
}

/// USN-9740-1 lists CVE-2016-9809 for Ubuntu 24.04, but only because it also
/// covers older releases. The CVE record does not list 24.04.
#[test]
fn a_notice_cannot_add_a_release_that_the_cve_record_leaves_out() {
    let installed = || vec![package(NOBLE, "p", "p", "1.24")];
    let notice = advisory("USN-9740-1", NOBLE, "p", "1.24+esm1");
    let elsewhere = advisory("UBUNTU-CVE-1", "Ubuntu:Pro:16.04:LTS", "p", "1.8");
    assert_eq!(
        scan(NOBLE, installed(), None, vec![notice.clone()])
            .findings
            .len(),
        1
    );
    assert_eq!(
        scan(NOBLE, installed(), None, vec![notice, elsewhere]).findings,
        []
    );
}

#[test]
fn a_notice_without_a_cve_keeps_its_own_id() {
    let mut notice = advisory("USN-1-1", NOBLE, "p", "2");
    notice.cves.clear();
    let result = scan(
        NOBLE,
        vec![package(NOBLE, "p", "p", "1")],
        None,
        vec![notice],
    );
    assert_eq!(result.findings[0].id, "USN-1-1");
}

#[test]
fn respects_every_kind_of_bound() {
    let owned = |v: &str| (!v.is_empty()).then(|| v.to_owned());
    for (version, expected) in [
        ("0.9", false),
        ("1", true),
        ("1.5", true),
        ("2", true),
        ("2.1", false),
        ("7", true),
    ] {
        let mut feed = advisory("UBUNTU-CVE-1", NOBLE, "p", "");
        feed.affected[0].ranges = vec![VersionRange {
            introduced: owned("1"),
            fixed: None,
            last_affected: owned("2"),
        }];
        feed.affected[0].versions = vec!["7".to_owned()];
        let result = scan(
            NOBLE,
            vec![package(NOBLE, "p", "p", version)],
            None,
            vec![feed],
        );
        assert_eq!(!result.findings.is_empty(), expected, "{version}");
    }
}

#[test]
fn what_cannot_be_assessed_is_reported() {
    let foreign = Package {
        provenance: Provenance::ThirdParty {
            origin: "Docker".to_owned(),
        },
        ..package(NOBLE, "docker-ce", "docker-ce", "1")
    };
    let unknown = Package {
        provenance: Provenance::Unknown,
        ..package(NOBLE, "p", "p", "1")
    };
    let malformed = package(NOBLE, "q", "q", "1 2");
    let feed = vec![
        advisory("UBUNTU-CVE-1", NOBLE, "p", ""),
        advisory("USN-1", NOBLE, "q", "2"),
    ];
    let result = scan(NOBLE, vec![foreign, unknown, malformed], None, feed);
    assert_eq!(result.findings, []);
    let gap = |package: &str, origin: &str| CoverageGap::NoFeed {
        package: package.to_owned(),
        version: "1".to_owned(),
        origin: origin.to_owned(),
    };
    assert_eq!(
        result.gaps[..2],
        [gap("docker-ce", "Docker"), gap("p", "unknown")]
    );
    assert!(
        matches!(&result.gaps[2..], [CoverageGap::ParseError { item, .. }] if item == "USN-1 for q")
    );

    // A supported system whose release is not in the database.
    let result = scan(
        "Ubuntu:30.04:LTS",
        vec![package("Ubuntu:30.04:LTS", "p", "p", "1")],
        None,
        vec![],
    );
    assert_eq!(result.gaps.len(), 1);
    assert_eq!(result.assessed_packages, 0);
}

fn kernel(release: &str, version: &str) -> Package {
    package(
        NOBLE,
        &format!("linux-image-{release}-generic"),
        "linux-signed",
        version,
    )
}

#[test]
fn only_the_running_kernel_counts() {
    let installed = || {
        vec![
            kernel("6.8.0-31", "6.8.0-31.31"),
            kernel("6.8.0-90", "6.8.0-90.91"),
            package(NOBLE, "linux-libc-dev", "linux", "6.8.0-31.31"),
            package(NOBLE, "linux-image-generic", "linux-meta", "6.8.0-90.91"),
        ]
    };
    let feed = || {
        let mut later = advisory("UBUNTU-CVE-2", NOBLE, "linux", "6.8.0-100.100");
        later.cves = vec!["CVE-2".to_owned()];
        vec![
            advisory("UBUNTU-CVE-1", NOBLE, "linux", "6.8.0-50.51"),
            later,
        ]
    };
    let pending = Status::FixedPendingRestart {
        fixed_in: "6.8.0-50.51".to_owned(),
        installed: "6.8.0-90.91".to_owned(),
    };
    let open = fixed("6.8.0-100.100", Channel::Standard);

    // Running the old kernel: one fix only needs a restart.
    let result = scan(NOBLE, installed(), Some(Some(0)), feed());
    assert_eq!(statuses(&result), [("CVE-1", &pending), ("CVE-2", &open)]);
    assert_eq!(result.findings[0].source_package, "linux");
    assert_eq!(
        result.findings[0].binaries,
        ["linux-image-6.8.0-31-generic"]
    );
    // Running the new one.
    assert_eq!(
        statuses(&scan(NOBLE, installed(), Some(Some(1)), feed())),
        [("CVE-2", &open)]
    );
    // Not a live system: the newest kernel, with less confidence.
    let result = scan(NOBLE, installed(), None, feed());
    assert_eq!(statuses(&result), [("CVE-2", &open)]);
    assert_eq!(result.findings[0].confidence, Confidence::Medium);
    // A container shares the kernel of its host, which it cannot see.
    let result = scan(NOBLE, installed(), Some(None), feed());
    assert_eq!(result.findings, []);
    assert_eq!(
        result.gaps,
        [CoverageGap::UnknownKernel {
            release: "1".to_owned()
        }]
    );
}

#[test]
fn a_foreign_kernel_is_not_compared_with_the_distribution() {
    let pop = Package {
        provenance: Provenance::ThirdParty {
            origin: "pop-os-release".to_owned(),
        },
        ..package(NOBLE, "linux-image-7.3.9-generic", "linux", "7.3.9")
    };
    let result = scan(
        NOBLE,
        vec![pop],
        Some(Some(0)),
        vec![advisory("UBUNTU-CVE-1", NOBLE, "linux", "")],
    );
    assert_eq!(result.findings, []);
    assert!(
        matches!(&result.gaps[..], [CoverageGap::NoFeed { origin, .. }] if origin == "pop-os-release")
    );
}

#[test]
fn signed_debian_kernels_use_the_binary_version() {
    let image = Package {
        version: "6.1.76-1".to_owned(),
        source_version: "6.1.76+1".to_owned(),
        ..package(
            BOOKWORM,
            "linux-image-6.1.0-18-amd64",
            "linux-signed-amd64",
            "",
        )
    };
    let scan = |fixed| {
        scan(
            BOOKWORM,
            vec![image.clone()],
            Some(Some(0)),
            vec![advisory("DEBIAN-CVE-1", BOOKWORM, "linux", fixed)],
        )
    };
    assert_eq!(scan("6.1.76-1").findings, []);
    assert_eq!(scan("6.1.82-1").findings.len(), 1);
}

#[test]
fn the_rating_for_this_release_comes_first() {
    let mut feed = advisory("DEBIAN-CVE-1", BOOKWORM, "p", "");
    feed.severity.cvss_vector = Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_owned());
    let scan = |feed: &Advisory| {
        scan(
            BOOKWORM,
            vec![package(BOOKWORM, "p", "p", "1")],
            None,
            vec![feed.clone()],
        )
    };
    assert_eq!(scan(&feed).findings[0].rating, Some(Rating::Critical));
    feed.affected[0].urgency = Some("unimportant".to_owned());
    assert_eq!(scan(&feed).findings[0].rating, Some(Rating::Negligible));
}

fn rpm(name: &str, version: &str, module: Option<&str>) -> Package {
    Package {
        scheme: Scheme::Rpm,
        module_stream: module.map(str::to_owned),
        ..package(RHEL, name, "nodejs", version)
    }
}

/// Red Hat names binary packages. `openssl-libs` may be affected while
/// `openssl` is not.
#[test]
fn rpm_advisories_name_binary_packages() {
    let installed = vec![
        rpm("nodejs", "1:16.20-1.el9", None),
        rpm("npm", "1:8.19-1.16.20.el9", None),
    ];
    let feed = vec![advisory("REDHAT-CVE-1", RHEL, "npm", "1:8.19-1.16.21.el9")];
    let result = scan(RHEL, installed, None, feed);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].binaries, ["npm"]);
    assert_eq!(result.findings[0].source_package, "nodejs");
    assert_eq!(result.findings[0].confidence, Confidence::High);
}

#[test]
fn module_streams_are_kept_apart() {
    let feed = |stream: Option<&str>| {
        let mut feed = advisory("REDHAT-CVE-1", RHEL, "nodejs", "1:20.16-1.module+el9");
        feed.affected[0].module_stream = stream.map(str::to_owned);
        vec![feed]
    };
    let found = |installed: Option<&str>, stream| {
        let package = rpm("nodejs", "1:18.20-1.module+el9", installed);
        scan(RHEL, vec![package], None, feed(stream)).findings.len()
    };
    let (v18, v20) = (Some("nodejs:18"), Some("nodejs:20"));
    // 18 is lower than 20, but it is not an outdated 20.
    assert_eq!(found(v18, v20), 0);
    assert_eq!(found(None, v20), 0);
    assert_eq!(found(v18, None), 0);
    assert_eq!(found(v20, v20), 1);
    assert_eq!(found(None, None), 1);
}

#[test]
fn extended_support_has_its_own_fixes() {
    let feed = || {
        vec![
            advisory("REDHAT-CVE-1", RHEL, "nodejs", "2-9.el9"),
            advisory("REDHAT-CVE-1", RHEL_MINOR, "nodejs", "2-5.el9_4.1"),
        ]
    };
    let scan = |version| scan(RHEL, vec![rpm("nodejs", version, None)], None, feed());
    assert_eq!(scan("2-5.el9_4.1").findings, []);
    assert_eq!(scan("2-9.el9").findings, []);
    assert_eq!(
        statuses(&scan("2-5.el9")),
        [("CVE-1", &fixed("2-9.el9", Channel::Standard))]
    );
}

#[test]
fn reports_what_the_vendor_plans() {
    let mut feed = advisory("REDHAT-CVE-1", RHEL, "nodejs", "");
    feed.affected[0].note = Some("Will not fix".to_owned());
    let result = scan(RHEL, vec![rpm("nodejs", "1-1", None)], None, vec![feed]);
    assert_eq!(statuses(&result), [("CVE-1", &Status::AffectedNoFix)]);
    assert_eq!(
        result.findings[0].reasons,
        ["the vendor says: Will not fix"]
    );
}

#[test]
fn rpm_and_alpine_kernels() {
    let kernel = |name: &str, version: &str| Package {
        scheme: Scheme::Rpm,
        ..package(RHEL, name, "kernel", version)
    };
    let installed = vec![
        kernel("kernel-core", "0:5.14.0-362.el9"),
        kernel("kernel-core", "0:5.14.0-427.el9"),
        kernel("kernel-modules-core", "0:5.14.0-362.el9"),
        kernel("kernel-headers", "0:5.14.0-427.el9"),
    ];
    let feed = advisory("REDHAT-CVE-1", RHEL, "kernel-core", "0:5.14.0-400.el9");
    let result = scan(RHEL, installed, Some(Some(0)), vec![feed]);
    let pending = Status::FixedPendingRestart {
        fixed_in: "0:5.14.0-400.el9".to_owned(),
        installed: "0:5.14.0-427.el9".to_owned(),
    };
    assert_eq!(statuses(&result), [("CVE-1", &pending)]);

    let apk = |name: &str, source: &str| Package {
        scheme: Scheme::Apk,
        ..package(ALPINE, name, source, "6.6.7-r0")
    };
    // `linux-pam` is an ordinary package.
    let installed = vec![apk("linux-lts", "linux-lts"), apk("linux-pam", "linux-pam")];
    let feed = vec![
        advisory("ALPINE-CVE-1", ALPINE, "linux-lts", "6.6.8-r0"),
        advisory("ALPINE-CVE-1", ALPINE, "linux-pam", "6.6.8-r0"),
    ];
    let result = scan(ALPINE, installed.clone(), Some(None), feed.clone());
    assert_eq!(result.findings.len(), 1, "only linux-pam");
    assert_eq!(
        scan(ALPINE, installed, Some(Some(0)), feed).findings.len(),
        2
    );
}

#[test]
fn an_advisory_can_name_the_source_only() {
    let feed = advisory("REDHAT-CVE-1", RHEL, "source:nodejs", "");
    let result = scan(RHEL, vec![rpm("npm", "1-1", None)], None, vec![feed]);
    assert_eq!(result.findings[0].binaries, ["npm"]);
}

/// Rocky Linux lists fixes only, and not all of them.
#[test]
fn rebuilds_fall_back_to_red_hat() {
    let installed = || {
        let provenance = Provenance::Distro {
            ecosystem: ROCKY.to_owned(),
        };
        vec![Package {
            provenance,
            ..rpm("npm", "2-1.el9", None)
        }]
    };
    let unfixed = || advisory("REDHAT-CVE-1", RHEL, "npm", "");
    let result = scan(ROCKY, installed(), None, vec![unfixed()]);
    assert_eq!(statuses(&result), [("CVE-1", &Status::AffectedNoFix)]);
    assert_eq!(result.findings[0].confidence, Confidence::Medium);
    assert!(result.findings[0].reasons[0].contains("according to Red Hat"));
    // Its own word counts, also if it says that this version has the fix.
    let fixed_here = advisory("RLSA-2024:1", ROCKY, "npm", "2-1.el9");
    assert_eq!(
        scan(ROCKY, installed(), None, vec![unfixed(), fixed_here]).findings,
        []
    );
}
