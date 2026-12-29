//! Decides which advisories apply to an inventory. No I/O.

mod kernel;
mod rating;
mod verdict;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use hs_types::{
    Advisory, AdvisoryStore, Channel, Confidence, CoverageGap, Finding, Inventory, NameKind, Os,
    Package, Provenance, SOURCE_PREFIX, Scheme, StoreError,
};

/// The result of matching an inventory.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Assessment {
    /// Vulnerabilities, most severe first.
    pub findings: Vec<Finding>,
    /// Anything that could not be assessed, including what the inventory
    /// already reported.
    pub gaps: Vec<CoverageGap>,
    /// Decisions the reader should know about.
    pub notes: Vec<String>,
    /// Number of binary packages that were compared with a feed.
    pub assessed_packages: usize,
}

/// Packages built from the same source, which are reported together.
struct Group<'a> {
    source: &'a str,
    version: &'a str,
    confidence: Confidence,
    binaries: Vec<&'a Package>,
}

/// One name to look up, and what to compare.
struct Lookup<'a> {
    name: Cow<'a, str>,
    version: &'a str,
    module: Option<&'a str>,
    binaries: Vec<&'a str>,
}

impl<'a> Group<'a> {
    /// Debian, Ubuntu and Alpine write advisories about source packages, the
    /// RHEL family about binary packages.
    fn lookups(&self, kind: NameKind) -> Vec<Lookup<'a>> {
        match kind {
            NameKind::Source => vec![Lookup {
                name: Cow::Borrowed(self.source),
                version: self.version,
                module: None,
                binaries: self.binaries.iter().map(|p| p.name.as_str()).collect(),
            }],
            NameKind::Binary => {
                let mut lookups: Vec<_> = self
                    .binaries
                    .iter()
                    .map(|package| Lookup {
                        name: Cow::Borrowed(&package.name),
                        version: &package.version,
                        module: package.module_stream.as_deref(),
                        binaries: vec![&package.name],
                    })
                    .collect();
                // Some advisories name the source package only.
                lookups.push(Lookup {
                    name: Cow::Owned(format!("{SOURCE_PREFIX}{}", self.source)),
                    version: self.version,
                    module: self
                        .binaries
                        .first()
                        .and_then(|p| p.module_stream.as_deref()),
                    binaries: self.binaries.iter().map(|p| p.name.as_str()).collect(),
                });
                lookups
            }
        }
    }
}

/// Matches every package in `inventory` against `store`.
///
/// # Errors
///
/// Returns an error if the advisory database cannot be read.
pub fn match_all(
    inventory: &Inventory,
    store: &dyn AdvisoryStore,
) -> Result<Assessment, StoreError> {
    let mut result = Assessment {
        gaps: inventory.gaps.clone(),
        ..Assessment::default()
    };
    let Some(ecosystem) = inventory.os.ecosystem.as_deref() else {
        return Ok(result);
    };
    let kind = store.name_kind(ecosystem)?;
    let covered = kind.is_some();
    let scope = Scope {
        store,
        ecosystem,
        kind: kind.unwrap_or(NameKind::Source),
        extra: Extra::new(&inventory.os),
        upstream: match rebuilt_from(ecosystem) {
            Some(upstream) if store.name_kind(&upstream)?.is_some() => Some(upstream),
            _ => None,
        },
    };

    let mut groups: BTreeMap<(&str, &str), Group<'_>> = BTreeMap::new();
    let mut kernels = Vec::new();
    for (index, package) in inventory.packages.iter().enumerate() {
        // The running kernel is handled below, wherever it came from.
        if kernel::is_kernel(package) {
            kernels.push((index, package));
            continue;
        }
        if let Some(gap) = no_feed(package, ecosystem, covered) {
            result.gaps.push(gap);
            continue;
        }
        let key = (
            package.source_name.as_str(),
            package.source_version.as_str(),
        );
        let group = groups.entry(key).or_insert_with(|| Group {
            source: &package.source_name,
            version: &package.source_version,
            confidence: package.provenance_confidence,
            binaries: Vec::new(),
        });
        group.confidence = group.confidence.min(package.provenance_confidence);
        group.binaries.push(package);
    }

    for group in groups.values() {
        let findings = assess(&scope, group, &mut result.gaps)?;
        result.findings.extend(findings);
        result.assessed_packages += group.binaries.len();
    }
    kernel::assess(inventory, &kernels, &scope, covered, &mut result)?;

    result.findings.sort_by(|a, b| {
        // Unscored counts as medium, so that it is not overlooked.
        let rank = |f: &Finding| f.rating.unwrap_or(hs_types::Rating::Medium);
        rank(b)
            .cmp(&rank(a))
            .then_with(|| (&a.source_package, &a.id).cmp(&(&b.source_package, &b.id)))
    });
    Ok(result)
}

/// Why the distribution's advisories do not cover this package, if so.
fn no_feed(package: &Package, ecosystem: &str, covered: bool) -> Option<CoverageGap> {
    let origin = match &package.provenance {
        Provenance::Distro { ecosystem: theirs } if theirs == ecosystem && covered => return None,
        Provenance::Distro { ecosystem } => format!("{ecosystem} (no advisories loaded)"),
        Provenance::ThirdParty { origin } => origin.clone(),
        Provenance::Unknown => "unknown".to_owned(),
    };
    Some(CoverageGap::NoFeed {
        package: package.name.clone(),
        version: package.version.clone(),
        origin,
    })
}

/// A second set of advisories, for customers with a special subscription.
struct Extra {
    ecosystem: String,
    channel: Channel,
}

impl Extra {
    fn new(os: &Os) -> Option<Self> {
        // Ubuntu lists vulnerabilities whose fix needs a Pro subscription only
        // under this second name. Looking up the normal name alone would miss
        // them.
        let pro = os
            .ecosystem
            .as_deref()?
            .strip_prefix("Ubuntu:")
            .map(|release| Self {
                ecosystem: format!("Ubuntu:Pro:{release}"),
                channel: Channel::UbuntuPro,
            });
        // A system that stays on RHEL 9.4 gets fixes with lower versions than
        // those for the latest minor release.
        let minor = os.minor_ecosystem.clone();
        pro.or(minor.map(|ecosystem| Self {
            ecosystem,
            channel: Channel::ExtendedSupport,
        }))
    }
}

/// The release of RHEL that a distribution rebuilds.
#[must_use]
pub fn rebuilt_from(ecosystem: &str) -> Option<String> {
    let version = ["Rocky Linux:", "AlmaLinux:"]
        .iter()
        .find_map(|n| ecosystem.strip_prefix(n))?;
    Some(format!("Red Hat:{version}"))
}

/// Where to look for advisories.
struct Scope<'a> {
    store: &'a dyn AdvisoryStore,
    ecosystem: &'a str,
    kind: NameKind,
    extra: Option<Extra>,
    /// Another distribution with the same sources, if its advisories are
    /// available.
    upstream: Option<String>,
}

/// Finds the vulnerabilities of one source package.
fn assess(
    scope: &Scope<'_>,
    group: &Group<'_>,
    gaps: &mut Vec<CoverageGap>,
) -> Result<Vec<Finding>, StoreError> {
    let mut answers = Vec::new();
    for lookup in group.lookups(scope.kind) {
        let normal = scope.store.lookup(scope.ecosystem, &lookup.name)?;
        let extra = match &scope.extra {
            Some(extra) => scope.store.lookup(&extra.ecosystem, &lookup.name)?,
            None => Vec::new(),
        };
        answers.push((lookup, normal, extra));
    }
    let own = conclude(scope, group, &answers, gaps)?;
    let Some(upstream) = &scope.upstream else {
        return Ok(own);
    };

    // Rocky Linux and AlmaLinux are built from the sources of RHEL, but their
    // own lists leave out flaws without a fix, and some with one.
    let mut answers = Vec::new();
    for lookup in group.lookups(NameKind::Binary) {
        let advisories = scope.store.lookup(upstream, &lookup.name)?;
        answers.push((lookup, advisories, Vec::new()));
    }
    let mut findings = conclude(scope, group, &answers, gaps)?;
    let known: HashSet<String> = own_ids(scope, group)?;
    findings.retain(|finding| !known.contains(&finding.id));
    for finding in &mut findings {
        finding.confidence = finding.confidence.min(Confidence::Medium);
        finding.reasons.insert(
            0,
            "according to Red Hat, whose sources this package shares".into(),
        );
    }
    findings.extend(own);
    Ok(findings)
}

/// All vulnerabilities that the distribution itself mentions for these
/// packages, whether they apply to this version or not.
fn own_ids(scope: &Scope<'_>, group: &Group<'_>) -> Result<HashSet<String>, StoreError> {
    let mut known = HashSet::new();
    for lookup in group.lookups(scope.kind) {
        for advisory in scope.store.lookup(scope.ecosystem, &lookup.name)? {
            let same_module = advisory
                .affected
                .iter()
                .any(|a| a.module_stream.as_deref() == lookup.module);
            if same_module {
                known.extend(ids(&advisory).map(str::to_owned));
            }
        }
    }
    Ok(known)
}

/// A lookup, with the advisories from the normal and the extra ecosystem.
type Answer<'a> = (Lookup<'a>, Vec<Advisory>, Vec<Advisory>);

/// Turns advisories into findings.
fn conclude(
    scope: &Scope<'_>,
    group: &Group<'_>,
    answers: &[Answer<'_>],
    gaps: &mut Vec<CoverageGap>,
) -> Result<Vec<Finding>, StoreError> {
    let scheme = group
        .binaries
        .first()
        .map_or(Scheme::Deb, |package| package.scheme);
    let extra_channel = scope
        .extra
        .as_ref()
        .map_or(Channel::Standard, |extra| extra.channel);

    // One vulnerability can appear in several advisories. A notice covers many.
    let mut by_id: BTreeMap<&str, verdict::Evidence<'_>> = BTreeMap::new();
    let mut broken = HashSet::new();
    for (lookup, normal, extra) in answers {
        for (advisories, is_extra) in [(normal, false), (extra, true)] {
            for advisory in advisories {
                let claim = match verdict::evaluate(advisory, scheme, lookup) {
                    Ok(Some(claim)) => claim,
                    Ok(None) => continue,
                    Err(detail) => {
                        if broken.insert(&advisory.native_id) {
                            gaps.push(CoverageGap::ParseError {
                                item: format!("{} for {}", advisory.native_id, lookup.name),
                                detail,
                            });
                        }
                        continue;
                    }
                };
                let claim = if is_extra && extra_channel == Channel::UbuntuPro {
                    verdict::on_pro_branch(claim, lookup.version)
                } else {
                    claim
                };
                for id in ids(advisory) {
                    let evidence = by_id.entry(id).or_default();
                    evidence.add(advisory, claim, is_extra, &lookup.binaries);
                }
            }
        }
    }

    // Only Debian and Ubuntu publish both notices and a record for each CVE.
    let has_records = scheme == Scheme::Deb;
    let mut findings = Vec::new();
    for (id, evidence) in &by_id {
        // A notice lists the CVEs of all releases it covers, without saying
        // which release each one affects. The CVE record does. If there is one
        // and it leaves out this package, the package is not affected.
        if has_records
            && !evidence.has_cve_record(id)
            && scope.store.has_record(scope.ecosystem, id)?
        {
            continue;
        }
        findings.extend(evidence.finding(id, group, scheme, extra_channel));
    }
    Ok(findings)
}

/// The CVEs an advisory is about, or its own ID if none is assigned.
fn ids(advisory: &Advisory) -> impl Iterator<Item = &str> {
    let own = advisory.cves.is_empty().then_some(&advisory.native_id);
    advisory.cves.iter().chain(own).map(String::as_str)
}
