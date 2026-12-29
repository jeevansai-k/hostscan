//! Converts records in the [OSV format](https://ossf.github.io/osv-schema/).

use std::borrow::Cow;
use std::cmp::Ordering;

use hs_types::{Advisory, Affected, NameKind, Scheme, Severity, VersionRange};
use hs_vercmp::compare;
use serde::Deserialize;

use crate::Skipped;

#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow)]
    id: Cow<'a, str>,
    #[serde(default, borrow)]
    summary: Option<Cow<'a, str>>,
    #[serde(default)]
    withdrawn: Option<serde::de::IgnoredAny>,
    #[serde(default, borrow)]
    upstream: Vec<Cow<'a, str>>,
    #[serde(default, borrow)]
    aliases: Vec<Cow<'a, str>>,
    #[serde(default, borrow)]
    related: Vec<Cow<'a, str>>,
    #[serde(default, borrow)]
    severity: Vec<Score<'a>>,
    #[serde(default, borrow)]
    affected: Vec<Entry<'a>>,
}

#[derive(Deserialize)]
struct Score<'a> {
    #[serde(default, rename = "type", borrow)]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    score: Cow<'a, str>,
}

#[derive(Deserialize)]
struct Entry<'a> {
    #[serde(default, borrow)]
    package: Option<Name<'a>>,
    #[serde(default, borrow)]
    ranges: Vec<Range<'a>>,
    #[serde(default, borrow)]
    versions: Vec<Cow<'a, str>>,
    #[serde(default, borrow)]
    ecosystem_specific: Option<Specific<'a>>,
}

#[derive(Deserialize)]
struct Name<'a> {
    #[serde(borrow)]
    ecosystem: Cow<'a, str>,
    #[serde(borrow)]
    name: Cow<'a, str>,
}

#[derive(Deserialize)]
struct Range<'a> {
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
    #[serde(borrow)]
    events: Vec<Event<'a>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event<'a> {
    #[serde(borrow)]
    Introduced(Cow<'a, str>),
    #[serde(borrow)]
    Fixed(Cow<'a, str>),
    #[serde(borrow)]
    LastAffected(Cow<'a, str>),
    Limit(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct Specific<'a> {
    #[serde(default, borrow)]
    urgency: Option<Cow<'a, str>>,
}

/// Converts one record.
///
/// # Errors
///
/// Returns the reason if the record does not belong in the database.
pub fn parse(json: &[u8]) -> Result<Advisory, Skipped> {
    let invalid = |reason: String| Skipped::Invalid(reason);
    let record: Record<'_> =
        serde_json::from_slice(json).map_err(|error| invalid(error.to_string()))?;
    // Livepatch notices (LSN) describe patches to a running kernel, not
    // packages. Reading them as package fixes would be wrong.
    if record.withdrawn.is_some() || record.id.starts_with("LSN-") {
        return Err(Skipped::NotRelevant);
    }
    let mut affected = Vec::new();
    for entry in &record.affected {
        let Some(package) = &entry.package else {
            continue;
        };
        match ecosystem(&package.ecosystem) {
            Release::Known(name) => {
                let summary = record.summary.as_deref().unwrap_or_default();
                affected.push(convert(entry, name, &package.name, summary).map_err(invalid)?);
            }
            Release::OtherProduct => {}
            Release::Unknown => {
                return Err(invalid(format!("unknown release {:?}", package.ecosystem)));
            }
        }
    }
    if affected.is_empty() {
        return Err(Skipped::NotRelevant);
    }
    let cves = cves(&record);
    let summary = record.summary.as_deref().unwrap_or_default();
    if cves.is_empty() && (is_routine(summary) || is_bug_fix(&record.id)) {
        return Err(Skipped::NotRelevant);
    }
    let mut severity = severity(&record.severity);
    if severity.vendor.is_none() {
        severity.vendor = rating_in_title(summary);
    }
    Ok(Advisory {
        cves,
        severity,
        native_id: record.id.into_owned(),
        affected,
    })
}

/// Whether a notice without a CVE announces something other than a
/// vulnerability. Anything unclear is kept.
fn is_routine(summary: &str) -> bool {
    const TOPICS: [&str; 9] = [
        "regression",
        "bugfix",
        "new timezone database",
        "database update",
        "new upstream version",
        "new package",
        "end of life",
        "end of support",
        "version number correction",
    ];
    let summary = summary.to_lowercase();
    TOPICS.iter().any(|topic| summary.contains(topic))
}

/// `ALBA-…` and `ALEA-…` announce bug fixes and enhancements, `ALSA-…` security
/// fixes. Rocky Linux and Red Hat use the same scheme.
fn is_bug_fix(id: &str) -> bool {
    id.get(2..5)
        .is_some_and(|kind| kind == "BA-" || kind == "EA-")
}

/// Titles start with the rating, as in `Important: openssl security update`.
fn rating_in_title(title: &str) -> Option<String> {
    let (rating, _) = title.split_once(':')?;
    ["Critical", "Important", "Moderate", "Low"]
        .contains(&rating)
        .then(|| rating.to_owned())
}

/// Finds the module stream in a title such as
/// `Important: nodejs:20 security update`. Nothing else in the record names it.
fn module_in_title(title: &str) -> Option<String> {
    let is_module = |word: &&str| {
        word.split_once(':').is_some_and(|(name, stream)| {
            let valid = |text: &str| {
                text.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
            };
            !name.is_empty() && !stream.is_empty() && valid(name) && valid(stream)
        })
    };
    let words: Vec<&str> = title
        .split_whitespace()
        .map(|word| word.trim_end_matches(','))
        .filter(is_module)
        .collect();
    // With several, it is unclear which package belongs to which.
    match words[..] {
        [module] => Some(module.to_owned()),
        _ => None,
    }
}

enum Release {
    Known(String),
    /// A separate product, such as FIPS builds or kernels for special hardware.
    /// The scanner treats packages from those archives as third party.
    OtherProduct,
    Unknown,
}

fn ecosystem(name: &str) -> Release {
    let parts: Vec<_> = name.split(':').collect();
    let number =
        |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    if ["FIPS", "Realtime", "BlueField", "NVIDIA", "Nvidia"]
        .iter()
        .any(|word| name.contains(word))
    {
        return Release::OtherProduct;
    }
    match parts[..] {
        ["Debian", version] if number(version) => Release::Known(name.to_owned()),
        // `LTS` is sometimes missing, which would split a release in two.
        ["Ubuntu", version] | ["Ubuntu", version, "LTS"] if number(version) => {
            Release::Known(format!("Ubuntu:{version}{}", lts(version)))
        }
        ["Ubuntu", "Pro", version] | ["Ubuntu", "Pro", version, "LTS"] if number(version) => {
            Release::Known(format!("Ubuntu:Pro:{version}{}", lts(version)))
        }
        // Version 8 and older use another package database.
        ["Rocky Linux" | "AlmaLinux", "9" | "10"] => Release::Known(name.to_owned()),
        ["Rocky Linux" | "AlmaLinux", version] if number(version) => Release::OtherProduct,
        ["Alpine", version] if version.strip_prefix('v').is_some_and(number) => {
            Release::Known(name.to_owned())
        }
        // Records from other ecosystems can appear through shared CVEs.
        [
            "Debian" | "Ubuntu" | "Rocky Linux" | "AlmaLinux" | "Alpine",
            ..,
        ] => Release::Unknown,
        _ => Release::OtherProduct,
    }
}

fn lts(version: &str) -> &'static str {
    let even_year = version
        .strip_suffix(".04")
        .and_then(|year| year.parse::<u32>().ok())
        .is_some_and(|year| year % 2 == 0);
    if even_year { ":LTS" } else { "" }
}

fn convert(
    entry: &Entry<'_>,
    ecosystem: String,
    name: &str,
    title: &str,
) -> Result<Affected, String> {
    let (scheme, name_kind) = match ecosystem.split(':').next() {
        Some("Rocky Linux" | "AlmaLinux") => (Scheme::Rpm, NameKind::Binary),
        Some("Alpine") => (Scheme::Apk, NameKind::Source),
        _ => (Scheme::Deb, NameKind::Source),
    };
    let mut ranges = Vec::new();
    for range in entry
        .ranges
        .iter()
        .filter(|range| range.kind == "ECOSYSTEM")
    {
        spans(&range.events, scheme, &mut ranges)?;
    }
    // Builds for a module have it in their release, as in `1.module+el9.4.0`.
    let is_modular = scheme == Scheme::Rpm
        && ranges
            .iter()
            .filter_map(|r| r.fixed.as_deref())
            .any(|v| v.contains(".module"));
    let module_stream = if is_modular {
        let stream = module_in_title(title);
        Some(stream.ok_or_else(|| format!("no module stream in {title:?}"))?)
    } else {
        None
    };
    Ok(Affected {
        ecosystem,
        name: name.to_owned(),
        name_kind,
        module_stream,
        versions: entry
            .versions
            .iter()
            .filter(|version| !covered(version, &ranges, scheme))
            .map(|version| version.clone().into_owned())
            .collect(),
        ranges,
        urgency: entry
            .ecosystem_specific
            .as_ref()
            .and_then(|s| s.urgency.as_deref())
            .map(str::to_owned),
        note: None,
    })
}

/// Each `introduced` event opens a range, and `fixed` or `last_affected` ends it.
fn spans(
    events: &[Event<'_>],
    scheme: Scheme,
    ranges: &mut Vec<VersionRange>,
) -> Result<(), String> {
    let mut open: Option<Option<String>> = None;
    for event in events {
        let (fixed, last_affected) = match event {
            Event::Introduced(version) => {
                if let Some(introduced) = open.take() {
                    ranges.push(VersionRange {
                        introduced,
                        fixed: None,
                        last_affected: None,
                    });
                }
                // "0" sorts before every version by definition.
                open = Some((version != "0").then(|| version.clone().into_owned()));
                continue;
            }
            Event::Fixed(version) => (Some(version.clone().into_owned()), None),
            Event::LastAffected(version) => (None, Some(version.clone().into_owned())),
            Event::Limit(_) => return Err("ranges with a limit are not supported".to_owned()),
        };
        if let Some(introduced) = open.take() {
            ranges.push(VersionRange {
                introduced,
                fixed,
                last_affected,
            });
            continue;
        }
        // Alpine can name several fixes. The first one counts.
        let earlier = ranges
            .last_mut()
            .and_then(|range| range.fixed.as_mut())
            .zip(fixed);
        let (known, new) = earlier.ok_or("a range ends before it starts")?;
        let order = compare(scheme, &new, known).map_err(|error| format!("{error}: {new:?}"))?;
        if order.is_lt() {
            *known = new;
        }
    }
    if let Some(introduced) = open {
        ranges.push(VersionRange {
            introduced,
            fixed: None,
            last_affected: None,
        });
    }
    Ok(())
}

/// Whether one of the ranges includes `version`, so that it need not be stored.
fn covered(version: &str, ranges: &[VersionRange], scheme: Scheme) -> bool {
    let is = |bound: &Option<String>, wanted: fn(Ordering) -> bool| {
        bound
            .as_deref()
            .is_none_or(|bound| compare(scheme, version, bound).is_ok_and(wanted))
    };
    // Without any bound, nothing would be compared, not even a broken version.
    compare(scheme, version, version).is_ok()
        && ranges.iter().any(|range| {
            is(&range.introduced, Ordering::is_ge)
                && is(&range.fixed, Ordering::is_lt)
                && is(&range.last_affected, Ordering::is_le)
        })
}

/// The CVEs a record is about. A CVE record names its CVE in its own ID.
fn cves(record: &Record<'_>) -> Vec<String> {
    let cve = |id: &str| -> Option<String> {
        let vendors = ["UBUNTU-", "DEBIAN-", "ALPINE-"];
        let id = vendors
            .iter()
            .find_map(|vendor| id.strip_prefix(vendor))
            .unwrap_or(id);
        id.starts_with("CVE-").then(|| id.to_owned())
    };
    if let Some(own) = cve(&record.id) {
        return vec![own];
    }
    let mut found: Vec<_> = record
        .upstream
        .iter()
        .chain(&record.aliases)
        .filter_map(|id| cve(id))
        .collect();
    if found.is_empty() {
        found = record.related.iter().filter_map(|id| cve(id)).collect();
    }
    found.sort_unstable();
    found.dedup();
    found
}

fn severity(scores: &[Score<'_>]) -> Severity {
    let find = |kind: &str| {
        let score = scores
            .iter()
            .find(|score| score.kind.as_deref() == Some(kind))?;
        Some(score.score.clone().into_owned())
    };
    // Some records leave out the type of Ubuntu's own rating.
    let untyped = || {
        Some(
            scores
                .iter()
                .find(|score| score.kind.is_none())?
                .score
                .clone()
                .into_owned(),
        )
    };
    Severity {
        vendor: find("Ubuntu").or_else(untyped),
        // CVSS 3 comes first because most records have it, which keeps scores comparable.
        cvss_vector: find("CVSS_V3")
            .or_else(|| find("CVSS_V4"))
            .or_else(|| find("CVSS_V2")),
    }
}
