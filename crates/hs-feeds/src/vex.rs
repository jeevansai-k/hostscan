//! Red Hat's VEX files, in the
//! [CSAF format](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html).
//!
//! There is one file for each CVE. It lists the fixed builds for every product,
//! and the packages that are affected without a fix.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use hs_types::{Advisory, Affected, NameKind, SOURCE_PREFIX, Scheme, Severity, VersionRange};
use hs_vercmp::compare;
use serde::Deserialize;

use crate::Skipped;

/// Major versions of RHEL that the scanner supports.
const MAJOR: [&str; 2] = ["9", "10"];

#[derive(Deserialize)]
struct Document<'a> {
    #[serde(borrow)]
    document: Info<'a>,
    #[serde(default, borrow)]
    product_tree: Tree<'a>,
    #[serde(default, borrow)]
    vulnerabilities: Vec<Vulnerability<'a>>,
}

#[derive(Deserialize)]
struct Info<'a> {
    #[serde(borrow)]
    tracking: Tracking<'a>,
    #[serde(default, borrow)]
    aggregate_severity: Option<Text<'a>>,
}

#[derive(Deserialize)]
struct Tracking<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
}

#[derive(Deserialize)]
struct Text<'a> {
    #[serde(borrow)]
    text: Cow<'a, str>,
}

#[derive(Default, Deserialize)]
struct Tree<'a> {
    #[serde(default, borrow)]
    branches: Vec<Branch<'a>>,
}

#[derive(Deserialize)]
struct Branch<'a> {
    #[serde(default, borrow)]
    branches: Vec<Branch<'a>>,
    #[serde(default, borrow)]
    product: Option<Product<'a>>,
}

#[derive(Deserialize)]
struct Product<'a> {
    #[serde(borrow)]
    product_id: Cow<'a, str>,
    #[serde(default, borrow)]
    product_identification_helper: Option<Identification<'a>>,
}

#[derive(Deserialize)]
struct Identification<'a> {
    #[serde(default, borrow)]
    cpe: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Vulnerability<'a> {
    #[serde(default, borrow)]
    cve: Option<Cow<'a, str>>,
    #[serde(default, borrow)]
    product_status: Status<'a>,
    #[serde(default, borrow)]
    remediations: Vec<Remediation<'a>>,
    #[serde(default, borrow)]
    scores: Vec<Score<'a>>,
}

#[derive(Default, Deserialize)]
struct Status<'a> {
    #[serde(default, borrow)]
    fixed: Vec<Cow<'a, str>>,
    #[serde(default, borrow)]
    known_affected: Vec<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Remediation<'a> {
    #[serde(borrow)]
    category: Cow<'a, str>,
    #[serde(default, borrow)]
    details: Cow<'a, str>,
    #[serde(default, borrow)]
    product_ids: Vec<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Score<'a> {
    #[serde(default, borrow)]
    cvss_v3: Option<Vector<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector<'a> {
    #[serde(default, borrow)]
    vector_string: Cow<'a, str>,
}

/// Which advisories a product belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Stream {
    /// `Red Hat:9`, for everyone who follows the latest minor release.
    Main(String),
    /// `Red Hat:9.4`, for customers who stay on that minor release.
    Minor(String),
}

/// Converts one file.
///
/// # Errors
///
/// Returns the reason if the file does not belong in the database.
pub fn parse_vex(json: &[u8]) -> Result<Advisory, Skipped> {
    let invalid = |reason: String| Skipped::Invalid(reason);
    let document: Document<'_> =
        serde_json::from_slice(json).map_err(|error| invalid(error.to_string()))?;
    let mut streams = HashMap::new();
    find_streams(&document.product_tree.branches, &mut streams);

    // Package and module, with the first fixed version.
    let mut fixed: BTreeMap<(&Stream, &str, Option<&str>), &str> = BTreeMap::new();
    let mut open: BTreeMap<(&Stream, &str, Option<&str>), Option<&str>> = BTreeMap::new();
    for vulnerability in &document.vulnerabilities {
        for id in &vulnerability.product_status.fixed {
            let Some((stream, component, module)) = split(id, &streams) else {
                continue;
            };
            // A container image, which is not installed as a package.
            let Some((name, version)) = split_build(component) else {
                continue;
            };
            if is_debug(name) {
                continue;
            }
            let first = fixed.entry((stream, name, module)).or_insert(version);
            // The same flaw can be fixed in several builds, one for each minor
            // release. All builds after the first one have the fix.
            let order = compare(Scheme::Rpm, version, first)
                .map_err(|error| invalid(format!("{error}: {id}")))?;
            if order == Ordering::Less {
                *first = version;
            }
        }
        let notes: HashMap<&str, &str> = vulnerability
            .remediations
            .iter()
            .filter(|r| ["no_fix_planned", "none_available"].contains(&&*r.category))
            .flat_map(|r| r.product_ids.iter().map(|id| (&**id, r.details.trim())))
            .collect();
        for id in &vulnerability.product_status.known_affected {
            let Some((stream, name, module)) = split(id, &streams) else {
                continue;
            };
            // Names with a slash are container images.
            if name.contains('/') || is_debug(name) {
                continue;
            }
            // "Affected" repeats what the entry says already.
            let note = notes.get(&**id).copied().filter(|note| *note != "Affected");
            open.insert((stream, name, module), note);
        }
    }
    open.retain(|key, _| !fixed.contains_key(key));
    // Most files name the affected binary packages. Some name the source only,
    // which then stands for everything built from it.
    let named: Vec<_> = open
        .keys()
        .chain(fixed.keys())
        .filter(|(_, name, _)| !name.ends_with(".src"))
        .copied()
        .collect();
    open.retain(|(stream, name, module), _| {
        name.strip_suffix(".src").is_none_or(|source| {
            !named
                .iter()
                .any(|(s, binary, m)| s == stream && m == module && binary.contains(source))
        })
    });

    let entry = |(stream, name, module): (&Stream, &str, Option<&str>),
                 fix: Option<&str>,
                 note: Option<&str>| {
        let (Stream::Main(ecosystem) | Stream::Minor(ecosystem)) = stream;
        Affected {
            ecosystem: ecosystem.clone(),
            name: name.strip_suffix(".src").map_or_else(
                || name.to_owned(),
                |source| format!("{SOURCE_PREFIX}{source}"),
            ),
            name_kind: NameKind::Binary,
            module_stream: module.map(str::to_owned),
            ranges: vec![VersionRange {
                introduced: None,
                fixed: fix.map(str::to_owned),
                last_affected: None,
            }],
            versions: Vec::new(),
            urgency: None,
            note: note.map(str::to_owned),
        }
    };
    let affected: Vec<_> = fixed
        .into_iter()
        .map(|(key, version)| entry(key, Some(version), None))
        .chain(open.into_iter().map(|(key, note)| entry(key, None, note)))
        .collect();
    if affected.is_empty() {
        return Err(Skipped::NotRelevant);
    }

    let first = document.vulnerabilities.first();
    let cve = first
        .and_then(|v| v.cve.as_deref())
        .unwrap_or(&document.document.tracking.id);
    let scores = document.vulnerabilities.iter().flat_map(|v| &v.scores);
    let vector = scores
        .filter_map(|score| score.cvss_v3.as_ref())
        .find(|v| !v.vector_string.is_empty());
    Ok(Advisory {
        native_id: format!("REDHAT-{cve}"),
        cves: vec![cve.to_owned()],
        severity: Severity {
            vendor: document
                .document
                .aggregate_severity
                .map(|severity| severity.text.into_owned()),
            cvss_vector: vector.map(|vector| vector.vector_string.clone().into_owned()),
        },
        affected,
    })
}

/// Collects the products that are releases of RHEL.
fn find_streams<'a>(branches: &'a [Branch<'a>], streams: &mut HashMap<&'a str, Stream>) {
    for branch in branches {
        if let Some(product) = &branch.product
            && let Some(cpe) = product
                .product_identification_helper
                .as_ref()
                .and_then(|h| h.cpe.as_deref())
            && let Some(stream) = stream(cpe)
        {
            streams.insert(&product.product_id, stream);
        }
        find_streams(&branch.branches, streams);
    }
}

/// Reads names such as `cpe:/a:redhat:enterprise_linux:9::appstream` and
/// `cpe:/a:redhat:rhel_eus:9.4::baseos`.
fn stream(cpe: &str) -> Option<Stream> {
    let mut parts = cpe.split(':').skip(2);
    let (vendor, product, version) = (parts.next()?, parts.next()?, parts.next()?);
    if vendor != "redhat" {
        return None;
    }
    let (major, minor) = version
        .split_once('.')
        .map_or((version, None), |(a, b)| (a, Some(b)));
    if !MAJOR.contains(&major) {
        return None;
    }
    // Realtime and similar add-ons share the main product name.
    match (product, minor) {
        ("enterprise_linux", _) => Some(Stream::Main(format!("Red Hat:{major}"))),
        (
            "enterprise_linux_eus"
            | "rhel_eus"
            | "rhel_e4s"
            | "rhel_aus"
            | "rhel_tus"
            | "rhel_eus_long_life",
            Some(minor),
        ) => Some(Stream::Minor(format!("Red Hat:{major}.{minor}"))),
        _ => None,
    }
}

/// Splits `product:component` and `product:component::module:stream`.
fn split<'a, 'b>(
    id: &'a str,
    streams: &'b HashMap<&str, Stream>,
) -> Option<(&'b Stream, &'a str, Option<&'a str>)> {
    let (product, component) = id.split_once(':')?;
    let stream = streams.get(product)?;
    let (component, module) = match component.split_once("::") {
        Some((component, module)) => (component, Some(module)),
        None => (component, None),
    };
    Some((stream, component, module))
}

/// Splits `openssl-libs-1:3.0.7-28.el9_4.x86_64` into name and version.
fn split_build(build: &str) -> Option<(&str, &str)> {
    let (rest, arch) = build.rsplit_once('.')?;
    if arch == "src" || build.contains('@') {
        return None;
    }
    // Only the name can contain more hyphens than the one before the version
    // and the one before the release.
    let release = rest.rfind('-')?;
    let version = rest.get(..release)?.rfind('-')?;
    Some((rest.get(..version)?, rest.get(version + 1..)?))
}

fn is_debug(name: &str) -> bool {
    name.ends_with("-debuginfo") || name.ends_with("-debugsource")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(fixed: &str, affected: &str, remediations: &str) -> String {
        format!(
            r#"{{"document":{{"tracking":{{"id":"CVE-2024-1"}},"aggregate_severity":{{"text":"Important"}}}},
            "product_tree":{{"branches":[{{"category":"vendor","branches":[
                {{"product":{{"product_id":"AppStream-9.3.0.Z.MAIN","product_identification_helper":{{"cpe":"cpe:/a:redhat:enterprise_linux:9::appstream"}}}}}},
                {{"product":{{"product_id":"BaseOS-9.4.0.GA","product_identification_helper":{{"cpe":"cpe:/o:redhat:enterprise_linux:9::baseos"}}}}}},
                {{"product":{{"product_id":"AppStream-9.2.0.Z.EUS","product_identification_helper":{{"cpe":"cpe:/a:redhat:rhel_eus:9.2::appstream"}}}}}},
                {{"product":{{"product_id":"red_hat_enterprise_linux_9","product_identification_helper":{{"cpe":"cpe:/o:redhat:enterprise_linux:9"}}}}}},
                {{"product":{{"product_id":"red_hat_enterprise_linux_8","product_identification_helper":{{"cpe":"cpe:/o:redhat:enterprise_linux:8"}}}}}},
                {{"product":{{"product_id":"openshift","product_identification_helper":{{"cpe":"cpe:/a:redhat:openshift:4.16::el9"}}}}}}
            ]}}]}},
            "vulnerabilities":[{{"cve":"CVE-2024-1","product_status":{{"fixed":[{fixed}],"known_affected":[{affected}]}},
            "remediations":[{remediations}],"scores":[{{"cvss_v3":{{"vectorString":"CVSS:3.1/x"}}}}]}}]}}"#
        )
    }

    /// Ecosystem, package, module, fixed version and note of each entry.
    fn entries(json: &str) -> Vec<String> {
        let advisory = parse_vex(json.as_bytes()).unwrap();
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        let line = |a: &Affected| {
            [
                a.ecosystem.clone(),
                a.name.clone(),
                text(&a.module_stream),
                text(&a.ranges[0].fixed),
                text(&a.note),
            ]
            .join("|")
        };
        advisory.affected.iter().map(line).collect()
    }

    #[test]
    fn reads_fixed_builds() {
        let fixed = r#"
            "BaseOS-9.4.0.GA:openssl-libs-1:3.0.7-30.el9.x86_64",
            "AppStream-9.3.0.Z.MAIN:openssl-libs-1:3.0.7-28.el9_3.x86_64",
            "AppStream-9.3.0.Z.MAIN:openssl-libs-1:3.0.7-28.el9_3.aarch64",
            "AppStream-9.3.0.Z.MAIN:openssl-1:3.0.7-28.el9_3.src",
            "AppStream-9.3.0.Z.MAIN:openssl-debuginfo-1:3.0.7-28.el9_3.x86_64",
            "AppStream-9.2.0.Z.EUS:openssl-libs-1:3.0.7-20.el9_2.1.x86_64",
            "AppStream-9.3.0.Z.MAIN:nodejs-1:20.16.0-1.module+el9.4.0+1+a.x86_64::nodejs:20",
            "openshift:openshift4/tool@sha256:abc_amd64",
            "openshift:openssl-libs-1:9-9.x86_64",
            "red_hat_enterprise_linux_8:openssl-libs-1:1.1.1-9.el8.x86_64""#;
        let expected = [
            "Red Hat:9|nodejs|nodejs:20|1:20.16.0-1.module+el9.4.0+1+a|",
            // The first of two fixes.
            "Red Hat:9|openssl-libs||1:3.0.7-28.el9_3|",
            "Red Hat:9.2|openssl-libs||1:3.0.7-20.el9_2.1|",
        ];
        assert_eq!(entries(&document(fixed, "", "")), expected);
    }

    #[test]
    fn reads_packages_without_a_fix() {
        let affected = r#"
            "red_hat_enterprise_linux_9:libgcrypt",
            "red_hat_enterprise_linux_9:libgcrypt-devel",
            "red_hat_enterprise_linux_9:libgcrypt.src",
            "red_hat_enterprise_linux_9:npm::nodejs:18",
            "red_hat_enterprise_linux_9:rhel9/podman",
            "red_hat_enterprise_linux_8:libgcrypt""#;
        let remediations = r#"
            {"category":"no_fix_planned","details":"Will not fix","product_ids":["red_hat_enterprise_linux_9:libgcrypt"]},
            {"category":"none_available","details":"Affected","product_ids":["red_hat_enterprise_linux_9:libgcrypt-devel"]},
            {"category":"workaround","details":"Do not","product_ids":["red_hat_enterprise_linux_9:npm::nodejs:18"]}"#;
        let json = document("", affected, remediations);
        let expected = [
            "Red Hat:9|libgcrypt|||Will not fix",
            "Red Hat:9|libgcrypt-devel|||",
            "Red Hat:9|npm|nodejs:18||",
        ];
        assert_eq!(entries(&json), expected);

        let advisory = parse_vex(json.as_bytes()).unwrap();
        assert_eq!(advisory.native_id, "REDHAT-CVE-2024-1");
        assert_eq!(advisory.severity.vendor.as_deref(), Some("Important"));
        assert_eq!(advisory.severity.cvss_vector.as_deref(), Some("CVSS:3.1/x"));
    }

    #[test]
    fn a_source_stands_for_its_packages_if_none_is_named() {
        let affected = r#"
            "red_hat_enterprise_linux_9:sed.src",
            "red_hat_enterprise_linux_9:popt.src",
            "red_hat_enterprise_linux_9:popt-devel""#;
        let expected = ["Red Hat:9|popt-devel|||", "Red Hat:9|source:sed|||"];
        assert_eq!(entries(&document("", affected, "")), expected);
    }

    #[test]
    fn a_fix_outranks_an_open_entry() {
        let json = document(
            r#""AppStream-9.3.0.Z.MAIN:jq-1.6-15.el9.x86_64""#,
            r#""red_hat_enterprise_linux_9:jq""#,
            "",
        );
        assert_eq!(entries(&json), ["Red Hat:9|jq||1.6-15.el9|"]);
    }

    #[test]
    fn skips_what_is_not_about_rhel() {
        let other = document(r#""openshift:a-1-1.x86_64""#, "", "");
        assert_eq!(parse_vex(other.as_bytes()), Err(Skipped::NotRelevant));
        for bad in ["", "{}", "[]"] {
            assert!(
                matches!(parse_vex(bad.as_bytes()), Err(Skipped::Invalid(_))),
                "{bad}"
            );
        }
    }
}
