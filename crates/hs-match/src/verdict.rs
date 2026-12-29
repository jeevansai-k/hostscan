//! Turns advisories about one vulnerability into a conclusion.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use hs_types::{
    Advisory, Affected, Channel, Confidence, Finding, Priority, Scheme, Severity, Status,
};
use hs_vercmp::compare;

use crate::{Group, Lookup, rating};

/// What one advisory says about the installed version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim<'a> {
    /// Vulnerable. Holds the first fixed version, if there is one.
    Affected(Option<&'a str>),
    /// Not vulnerable, because it has the fix or never had the flaw.
    NotAffected(Option<&'a str>),
}

/// Compares the installed version with every entry in `advisory` that is about
/// the same module stream. `None` if there is no such entry.
///
/// # Errors
///
/// Returns a description if a version cannot be compared.
pub(crate) fn evaluate<'a>(
    advisory: &'a Advisory,
    scheme: Scheme,
    lookup: &Lookup<'_>,
) -> Result<Option<Claim<'a>>, String> {
    let version = lookup.version;
    let mut fixed = None;
    // Versions of different streams, such as nodejs 18 and 20, say nothing
    // about each other.
    let mut entries = advisory
        .affected
        .iter()
        .filter(|entry| entry.module_stream.as_deref() == lookup.module)
        .peekable();
    if entries.peek().is_none() {
        return Ok(None);
    }
    for entry in entries {
        for range in &entry.ranges {
            // `None` as a bound means there is no limit on that side.
            let is = |bound: &Option<String>, wanted: fn(Ordering) -> bool| match bound {
                Some(bound) => compare(scheme, version, bound)
                    .map(wanted)
                    .map_err(|error| format!("{error} ({version:?} or {bound:?})")),
                None => Ok(true),
            };
            if is(&range.introduced, Ordering::is_ge)?
                && is(&range.fixed, Ordering::is_lt)?
                && is(&range.last_affected, Ordering::is_le)?
            {
                return Ok(Some(Claim::Affected(range.fixed.as_deref())));
            }
            fixed = fixed.or(range.fixed.as_deref());
        }
        if entry.versions.iter().any(|listed| listed == version) {
            return Ok(Some(Claim::Affected(None)));
        }
    }
    Ok(Some(Claim::NotAffected(fixed)))
}

/// Corrects a claim that comes from comparing a version with a Pro fix.
///
/// Pro builds are a separate branch. A later standard update can have a higher
/// version and still lack the fix. In Ubuntu 24.04, `gh` was fixed in
/// `0ubuntu0.2+esm1`, but the standard `0ubuntu0.3` is still vulnerable. So a
/// Pro fix only counts if the installed build is a Pro build too.
pub(crate) fn on_pro_branch<'a>(claim: Claim<'a>, version: &str) -> Claim<'a> {
    match claim {
        Claim::NotAffected(Some(fix))
            if !version.contains("esm")
                && compare(Scheme::Deb, version, fix).is_ok_and(Ordering::is_ge) =>
        {
            Claim::Affected(Some(fix))
        }
        _ => claim,
    }
}

/// All claims about one vulnerability.
#[derive(Debug, Default)]
pub(crate) struct Evidence<'a> {
    claims: Vec<(&'a Advisory, Claim<'a>, bool)>,
    /// Packages that at least one advisory calls affected.
    binaries: BTreeSet<String>,
}

/// Debian and Ubuntu publish one record per CVE, which they keep up to date.
/// Notices only describe the state when they were sent.
fn is_cve_record(advisory: &Advisory, id: &str) -> bool {
    advisory
        .native_id
        .strip_suffix(id)
        .is_some_and(|prefix| prefix.ends_with('-'))
}

impl<'a> Evidence<'a> {
    pub(crate) fn add(
        &mut self,
        advisory: &'a Advisory,
        claim: Claim<'a>,
        is_extra: bool,
        binaries: &[&str],
    ) {
        self.claims.push((advisory, claim, is_extra));
        if matches!(claim, Claim::Affected(_)) {
            self.binaries
                .extend(binaries.iter().map(|name| (*name).to_owned()));
        }
    }

    pub(crate) fn has_cve_record(&self, id: &str) -> bool {
        self.claims
            .iter()
            .any(|(advisory, ..)| is_cve_record(advisory, id))
    }

    /// Claims from one channel and one kind of record.
    fn select(&self, id: &str, cve_record: bool, extra: bool) -> Vec<Claim<'a>> {
        self.claims
            .iter()
            .filter(|(advisory, _, is_extra)| {
                *is_extra == extra && is_cve_record(advisory, id) == cve_record
            })
            .map(|(_, claim, _)| *claim)
            .collect()
    }

    /// Combines the claims. `None` means the package is not vulnerable.
    pub(crate) fn finding(
        &self,
        id: &str,
        group: &Group<'_>,
        scheme: Scheme,
        extra_channel: Channel,
    ) -> Option<Finding> {
        let mut confidence = group.confidence;
        let mut reasons = Vec::new();

        // The CVE record decides. Notices fill in if there is none.
        let conclude = |extra: bool| {
            let record = combine(&self.select(id, true, extra), scheme);
            let notices = combine(&self.select(id, false, extra), scheme);
            (record.or(notices), record, notices)
        };
        let (standard, record, notices) = conclude(false);
        let (extra, extra_record, extra_notices) = conclude(true);

        let (claim, channel, record, notices) = match (standard, extra) {
            // Such a build can have a fix that the standard one lacks.
            (Some(Claim::Affected(_)), Some(Claim::NotAffected(Some(_)))) => return None,
            (Some(Claim::Affected(None)), Some(Claim::Affected(Some(fix)))) => (
                Claim::Affected(Some(fix)),
                extra_channel,
                extra_record,
                extra_notices,
            ),
            (Some(claim), _) => (claim, Channel::Standard, record, notices),
            (None, Some(claim)) => (claim, extra_channel, extra_record, extra_notices),
            (None, None) => return None,
        };
        let Claim::Affected(mut fix) = claim else {
            return None;
        };

        match (record, notices) {
            (None, _) if scheme == Scheme::Deb => {
                confidence = confidence.min(Confidence::Medium);
                reasons
                    .push("listed in a notice, but the vendor has no record for this CVE".into());
            }
            // The two disagree. Keep the finding, since hiding it is worse.
            (Some(Claim::Affected(None)), Some(Claim::Affected(Some(notice)))) => {
                fix = Some(notice);
                confidence = confidence.min(Confidence::Medium);
                reasons.push("a notice names a fix that the CVE record does not".into());
            }
            (Some(Claim::Affected(_)), Some(Claim::NotAffected(Some(notice)))) => {
                confidence = Confidence::Low;
                reasons.push(format!(
                    "a notice says this was fixed in {notice}, but the CVE record disagrees"
                ));
            }
            _ => {}
        }
        if group.confidence < Confidence::High {
            reasons.push("the package origin is inferred, not confirmed".into());
        }

        reasons.extend(self.note());

        let (severity, rating) = self.severity(id);
        let mut advisories: Vec<_> = self
            .claims
            .iter()
            .map(|(advisory, ..)| advisory.native_id.clone())
            .collect();
        advisories.sort_unstable();
        advisories.dedup();

        Some(Finding {
            id: id.to_owned(),
            advisories,
            source_package: group.source.to_owned(),
            version: group.version.to_owned(),
            binaries: self.binaries.iter().cloned().collect(),
            status: match fix {
                Some(fix) => Status::Affected {
                    fixed_in: fix.to_owned(),
                    channel,
                },
                None => Status::AffectedNoFix,
            },
            severity,
            rating,
            confidence,
            reasons,
            applicability: None,
            priority: Priority::default(),
            suppressed_by: None,
        })
    }

    /// What the vendor plans to do, for a package without a fix.
    fn note(&self) -> Option<String> {
        let affected = self
            .claims
            .iter()
            .filter(|(_, claim, _)| *claim == Claim::Affected(None));
        let mut entries = affected.flat_map(|(advisory, ..)| &advisory.affected);
        let note = entries.find_map(|entry| entry.note.clone())?;
        Some(format!("the vendor says: {note}"))
    }

    /// The severity from the most specific source that has one.
    fn severity(&self, id: &str) -> (Severity, Option<hs_types::Rating>) {
        let mut advisories: Vec<_> = self.claims.iter().map(|(advisory, ..)| *advisory).collect();
        advisories.sort_by_key(|advisory| !is_cve_record(advisory, id));
        let first = |get: fn(&Advisory) -> Option<&String>| {
            advisories
                .iter()
                .find_map(|advisory| get(advisory))
                .cloned()
        };
        let urgency = |a: &Advisory| -> Option<String> {
            a.affected
                .iter()
                .find_map(|entry: &Affected| entry.urgency.clone())
        };
        let vendor = advisories.iter().find_map(|a| urgency(a));
        let severity = Severity {
            vendor: vendor.or_else(|| first(|a| a.severity.vendor.as_ref())),
            cvss_vector: first(|a| a.severity.cvss_vector.as_ref()),
        };
        let rating = rating::rate(&severity);
        (severity, rating)
    }
}

/// The least favourable claim. Among fixes, the last one that is needed.
fn combine<'a>(claims: &[Claim<'a>], scheme: Scheme) -> Option<Claim<'a>> {
    claims.iter().copied().reduce(|a, b| match (a, b) {
        (Claim::Affected(x), Claim::Affected(y)) => Claim::Affected(later(x, y, scheme)),
        (Claim::Affected(_), Claim::NotAffected(_)) => a,
        (Claim::NotAffected(_), Claim::Affected(_)) => b,
        (Claim::NotAffected(x), Claim::NotAffected(y)) => Claim::NotAffected(later(x, y, scheme)),
    })
}

fn later<'a>(a: Option<&'a str>, b: Option<&'a str>, scheme: Scheme) -> Option<&'a str> {
    match (a, b) {
        (Some(x), Some(y)) if compare(scheme, x, y).is_ok_and(Ordering::is_ge) => a,
        (_, Some(_)) => b,
        _ => a,
    }
}
