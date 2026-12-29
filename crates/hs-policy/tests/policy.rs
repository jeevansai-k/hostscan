//! Priorities and exceptions.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use hs_policy::{Exceptions, Exposure, days_since_epoch, exposure, prioritise};
use hs_types::{
    Channel, Confidence, Finding, Inventory, Listener, Package, Priority, Protocol, Provenance,
    Rating, Scheme, Severity, Status, Tier,
};

fn finding(id: &str, rating: Option<Rating>, fixed: bool) -> Finding {
    Finding {
        id: id.to_owned(),
        advisories: vec![],
        source_package: "openssh".to_owned(),
        version: "1:9.6p1-3ubuntu13".to_owned(),
        binaries: vec!["openssh-server".to_owned()],
        status: if fixed {
            Status::Affected {
                fixed_in: "2".to_owned(),
                channel: Channel::Standard,
            }
        } else {
            Status::AffectedNoFix
        },
        severity: Severity::default(),
        rating,
        confidence: Confidence::High,
        reasons: vec![],
        applicability: None,
        priority: Priority::default(),
        suppressed_by: None,
    }
}

fn exposed() -> Exposure {
    Exposure::from([("openssh".to_owned(), vec!["0.0.0.0:22 tcp".to_owned()])])
}

#[test]
fn the_first_matching_tier_wins() {
    use Rating::{High, Low, Medium};
    let (exposed, hidden) = (exposed(), Exposure::new());
    let kev = Some("2024-05-30");
    let cases = [
        (
            "exploited",
            Some(Low),
            false,
            None,
            kev,
            &hidden,
            Tier::ActNow,
        ),
        (
            "likely to be exploited",
            Some(Low),
            false,
            Some(0.10),
            None,
            &hidden,
            Tier::High,
        ),
        (
            "just below the limit",
            Some(Low),
            true,
            Some(0.0999),
            None,
            &hidden,
            Tier::Low,
        ),
        (
            "severe and exposed",
            Some(High),
            false,
            None,
            None,
            &exposed,
            Tier::High,
        ),
        (
            "severe, not exposed",
            Some(High),
            true,
            None,
            None,
            &hidden,
            Tier::Planned,
        ),
        (
            "exposed, not severe",
            Some(Medium),
            true,
            None,
            None,
            &exposed,
            Tier::Planned,
        ),
        ("no fix", Some(High), false, None, None, &hidden, Tier::Low),
        (
            "unscored counts as medium",
            None,
            true,
            None,
            None,
            &exposed,
            Tier::Planned,
        ),
        ("low", Some(Low), true, None, None, &exposed, Tier::Low),
    ];
    for (name, rating, fixed, epss, kev, exposure, expected) in cases {
        let mut finding = finding("CVE-1", rating, fixed);
        finding.priority.epss = epss;
        finding.priority.kev_added = kev.map(str::to_owned);
        let mut findings = [finding];
        prioritise(&mut findings, exposure);
        assert_eq!(findings[0].priority.tier, expected, "{name}");
        assert!(!findings[0].priority.reasons.is_empty(), "{name}");
    }
}

#[test]
fn the_most_urgent_comes_first() {
    let mut list = [
        finding("low", Some(Rating::Low), true),
        finding("medium", Some(Rating::Medium), true),
        finding("likely", Some(Rating::Low), true),
        finding("more-likely", Some(Rating::Low), true),
        finding("exploited", Some(Rating::Low), true),
    ];
    list[2].priority.epss = Some(0.2);
    list[3].priority.epss = Some(0.9);
    list[4].priority.kev_added = Some("2024-01-01".to_owned());
    prioritise(&mut list, &Exposure::new());
    let order: Vec<_> = list.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(
        order,
        ["exploited", "more-likely", "likely", "medium", "low"]
    );
}

#[test]
fn only_sockets_that_others_can_reach_count() {
    let package = Package {
        scheme: Scheme::Deb,
        name: "openssh-server".to_owned(),
        version: "1".to_owned(),
        arch: "amd64".to_owned(),
        source_name: "openssh".to_owned(),
        source_version: "1".to_owned(),
        module_stream: None,
        provenance: Provenance::Unknown,
        provenance_confidence: Confidence::High,
    };
    let listener = |address: &str, package| Listener {
        protocol: Protocol::Tcp,
        address: address.parse().unwrap(),
        program: None,
        package,
    };
    let mut inventory = Inventory {
        packages: vec![package],
        ..Inventory::default()
    };
    assert!(exposure(&inventory).is_empty());
    inventory.listeners = Some(vec![
        listener("127.0.0.1:22", Some(0)),
        listener("[::1]:22", Some(0)),
        listener("0.0.0.0:80", None),
    ]);
    assert!(exposure(&inventory).is_empty());
    inventory
        .listeners
        .as_mut()
        .unwrap()
        .push(listener("192.168.1.5:22", Some(0)));
    assert_eq!(exposure(&inventory)["openssh"], ["192.168.1.5:22 tcp"]);
}

const TODAY: &str = "2026-12-28";

fn suppression(changes: &[(&str, &str)]) -> String {
    let mut fields = vec![
        ("id", "CVE-1"),
        ("package", "openssh"),
        ("justification", "risk_accepted"),
        ("reason", "Replaced next month"),
        ("author", "sam"),
        ("expires", TODAY),
    ];
    for (key, value) in changes {
        fields.retain(|(k, _)| k != key);
        if *value != "-" {
            fields.push((key, value));
        }
    }
    let body: String = fields
        .iter()
        .map(|(k, v)| format!("{k} = \"{v}\"\n"))
        .collect();
    format!("schema = 1\n[[suppress]]\n{body}")
}

/// Applies the exceptions and returns whether the finding is hidden.
fn apply(exceptions: &Exceptions, today: &str) -> (Option<String>, Vec<String>) {
    let mut findings = [finding("CVE-1", None, true)];
    let messages = exceptions.apply(&mut findings, "noble", days_since_epoch(today).unwrap());
    (findings[0].suppressed_by.clone(), messages)
}

fn suppressed(changes: &[(&str, &str)], today: &str) -> (Option<String>, Vec<String>) {
    let mut exceptions = Exceptions::default();
    exceptions.add_suppressions(&suppression(changes)).unwrap();
    apply(&exceptions, today)
}

#[test]
fn an_expired_exception_stops_working() {
    let (hidden, messages) = suppressed(&[], TODAY);
    assert_eq!(
        hidden.unwrap(),
        "risk accepted: Replaced next month (sam, until 2026-12-28)"
    );
    assert!(messages.is_empty());

    let (hidden, messages) = suppressed(&[], "2026-12-29");
    assert_eq!(hidden, None);
    assert!(
        messages[0].contains("expired on 2026-12-28"),
        "{messages:?}"
    );
}

#[test]
fn an_exception_covers_only_what_it_names() {
    for (changes, covers) in [
        (&[("version", "1:9.6p1-3ubuntu13")][..], true),
        (&[("version", "1:9.6p1-3ubuntu13.1")], false),
        (&[("id", "CVE-2")], false),
        (&[("package", "openssl")], false),
    ] {
        let (hidden, messages) = suppressed(changes, TODAY);
        assert_eq!(hidden.is_some(), covers, "{changes:?}");
        // An exception without effect is probably a mistake or out of date.
        assert_eq!(messages.len(), usize::from(!covers), "{changes:?}");
    }
}

#[test]
fn incomplete_exceptions_are_errors() {
    for changes in [
        ("reason", "-"),
        ("reason", " "),
        ("author", "-"),
        ("expires", "-"),
        ("expires", "never"),
        ("expires", "2026-02-30"),
        ("justification", "because"),
        ("surprise", "field"),
    ] {
        let result = Exceptions::default().add_suppressions(&suppression(&[changes]));
        assert!(result.is_err(), "{changes:?}");
    }
    assert!(
        Exceptions::default()
            .add_suppressions("schema = 2")
            .is_err()
    );
    assert!(Exceptions::default().add_suppressions("").is_err());
    assert!(Exceptions::default().add_suppressions("schema = 1").is_ok());
}

fn vex(statements: &str) -> (Option<String>, Vec<String>) {
    let json = format!(
        r#"{{"@context":"https://openvex.dev/ns/v0.2.0","author":"Canonical Ltd.","timestamp":"2026-01-01T00:00:00Z","statements":[{statements}]}}"#
    );
    let mut exceptions = Exceptions::default();
    exceptions.add_vex(&json).unwrap();
    apply(&exceptions, TODAY)
}

fn statement(purl: &str, status: &str, more: &str) -> String {
    format!(
        r#"{{"vulnerability":{{"name":"CVE-1"}},"products":[{{"@id":"{purl}"}}],"status":"{status}"{more}}}"#
    )
}

#[test]
fn vex_statements_hide_findings() {
    const WHY: &str = r#","justification":"vulnerable_code_not_present""#;
    let any = "pkg:deb/ubuntu/openssh";
    let hidden = |purl, status, more| vex(&statement(purl, status, more)).0;
    assert_eq!(
        hidden(any, "not_affected", WHY).unwrap(),
        "VEX: Canonical Ltd. says not affected: vulnerable code not present"
    );
    assert!(hidden(any, "fixed", "").is_some());
    assert!(
        hidden(
            "pkg:deb/ubuntu/openssh-server@1%3A9.6p1-3ubuntu13?arch=amd64",
            "fixed",
            ""
        )
        .is_some()
    );
    assert!(
        hidden(
            "pkg:deb/ubuntu/openssh?arch=source&distro=esm-apps%2Fnoble",
            "fixed",
            ""
        )
        .is_some()
    );
    for (purl, status) in [
        (any, "affected"),
        (any, "under_investigation"),
        ("pkg:deb/ubuntu/openssh@1%3A9.6p1-3ubuntu14", "fixed"),
        ("pkg:deb/ubuntu/openssl", "fixed"),
        ("pkg:deb/ubuntu/openssh?arch=source&distro=jammy", "fixed"),
        ("pkg:rpm/redhat/openssh", "fixed"),
        ("pkg:deb/ubuntu/openssh%", "fixed"),
        ("https://example.com", "fixed"),
    ] {
        assert_eq!(hidden(purl, status, ""), None, "{purl} {status}");
    }
}

#[test]
fn the_latest_vex_statement_decides() {
    let at = |status: &str, time: &str| {
        statement(
            "pkg:deb/ubuntu/openssh",
            status,
            &format!(r#","justification":"x","timestamp":"{time}""#),
        )
    };
    let (old, new) = ("2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z");
    assert!(
        vex(&[at("affected", old), at("fixed", new)].join(","))
            .0
            .is_some()
    );
    assert!(
        vex(&[at("affected", new), at("fixed", old)].join(","))
            .0
            .is_none()
    );
}

#[test]
fn invalid_vex_is_an_error() {
    let unexplained = r#"{"author":"a","statements":[{"vulnerability":"CVE-1","products":[],"status":"not_affected"}]}"#;
    let unknown =
        r#"{"author":"a","statements":[{"vulnerability":"CVE-1","products":[],"status":"fine"}]}"#;
    for json in ["", "{}", unexplained, unknown] {
        assert!(Exceptions::default().add_vex(json).is_err(), "{json}");
    }
}
