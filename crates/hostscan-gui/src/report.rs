//! The reports of `hostscan`, prepared for display.
//!
//! Names and descriptions come from packages and advisories, which other people
//! wrote. They are only ever shown as text.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Tier {
    ActNow,
    High,
    Planned,
    Low,
}

impl Tier {
    pub(crate) const ALL: [Self; 4] = [Self::ActNow, Self::High, Self::Planned, Self::Low];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ActNow => "Act now",
            Self::High => "High",
            Self::Planned => "Planned",
            Self::Low => "Low",
        }
    }

    pub(crate) fn meaning(self) -> &'static str {
        match self {
            Self::ActNow => "Attackers are known to use them",
            Self::High => "Likely to be used, or severe and reachable",
            Self::Planned => "Fix with normal updates",
            Self::Low => "No fix yet, or little impact",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Rating {
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

impl Rating {
    pub(crate) fn name(rating: Option<Self>) -> &'static str {
        match rating {
            Some(Self::Critical) => "Critical",
            Some(Self::High) => "High",
            Some(Self::Medium) => "Medium",
            Some(Self::Low) => "Low",
            Some(Self::Negligible) => "Negligible",
            None => "Not rated",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum Status {
    Affected { fixed_in: String, channel: String },
    AffectedNoFix,
    FixedPendingRestart { installed: String },
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Finding {
    pub(crate) id: String,
    pub(crate) source_package: String,
    pub(crate) version: String,
    pub(crate) binaries: Vec<String>,
    pub(crate) status: Status,
    pub(crate) rating: Option<Rating>,
    pub(crate) priority: Priority,
    #[serde(default)]
    pub(crate) reasons: Vec<String>,
    suppressed_by: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Priority {
    pub(crate) tier: Tier,
    pub(crate) reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Os {
    pub(crate) name: String,
    pub(crate) ecosystem: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Database {
    pub(crate) source: String,
    pub(crate) age_days: u32,
    pub(crate) kev: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ProcessorFlaw {
    name: String,
    state: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Outdated {
    pub(crate) program: String,
    pub(crate) files: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "gap", rename_all = "snake_case")]
enum Gap {
    UnsupportedOs {
        name: String,
    },
    NoFeed {
        package: String,
        origin: String,
    },
    UnknownKernel {
        release: String,
    },
    StaleFeed {
        source: String,
        age_days: u32,
    },
    NoSignals,
    EolRelease {
        ecosystem: String,
    },
    NeedsPrivilege {
        check: String,
    },
    ParseError {
        item: String,
        detail: String,
    },
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Deserialize)]
struct RawReport {
    os: Os,
    kernel: Option<String>,
    database: Database,
    installed_packages: usize,
    assessed_packages: usize,
    findings: Vec<Finding>,
    #[serde(default)]
    processor_flaws: Vec<ProcessorFlaw>,
    #[serde(default)]
    outdated: Vec<Outdated>,
    gaps: Vec<Gap>,
    notes: Vec<String>,
}

/// What can be done about a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Remedy {
    Update,
    Restart,
    Subscription,
    None,
}

/// All vulnerabilities of one source package. The most urgent come first.
#[derive(Debug)]
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) binaries: Vec<String>,
    pub(crate) findings: Vec<Finding>,
    pub(crate) remedy: Remedy,
}

impl Package {
    pub(crate) fn tier(&self) -> Tier {
        self.findings
            .first()
            .map_or(Tier::Low, |finding| finding.priority.tier)
    }

    pub(crate) fn count(&self, tier: Tier) -> usize {
        self.findings
            .iter()
            .filter(|f| f.priority.tier == tier)
            .count()
    }

    pub(crate) fn worst(&self) -> Option<Rating> {
        self.findings.iter().filter_map(|f| f.rating).max()
    }
}

/// Something that was not checked, or only in part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unchecked {
    pub(crate) title: String,
    pub(crate) detail: String,
    /// Package names, for the list below it.
    pub(crate) names: Vec<String>,
}

/// How many installed packages are in which state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Census {
    /// One number for each of [`Tier::ALL`].
    pub(crate) affected: [usize; 4],
    pub(crate) clean: usize,
    pub(crate) unchecked: usize,
}

/// More packages than any system has. Keeps sums and drawings within bounds if
/// a report is damaged.
const MAX_PACKAGES: usize = 10_000_000;

/// Counts each installed package once, by its most urgent vulnerability.
fn census(packages: &[Package], installed: usize, assessed: usize) -> Census {
    let mut tiers: BTreeMap<&str, Tier> = BTreeMap::new();
    for finding in packages.iter().flat_map(|package| &package.findings) {
        for name in &finding.binaries {
            let tier = tiers.entry(name).or_insert(Tier::Low);
            *tier = (*tier).min(finding.priority.tier);
        }
    }
    let count = |tier| tiers.values().filter(|t| **t == tier).count();
    Census {
        affected: Tier::ALL.map(count),
        clean: assessed.saturating_sub(tiers.len()),
        unchecked: installed.saturating_sub(assessed),
    }
}

#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) census: Census,
    pub(crate) os: Os,
    pub(crate) kernel: Option<String>,
    pub(crate) database: Database,
    pub(crate) installed: usize,
    pub(crate) assessed: usize,
    pub(crate) packages: Vec<Package>,
    pub(crate) outdated: Vec<Outdated>,
    /// Name and state, as the kernel puts it.
    pub(crate) processor: Vec<(String, String)>,
    pub(crate) unchecked: Vec<Unchecked>,
    pub(crate) notes: Vec<String>,
    /// Whether some checks would work with administrator rights.
    pub(crate) needs_admin: bool,
}

impl Report {
    pub(crate) fn count(&self, tier: Tier) -> usize {
        self.packages
            .iter()
            .map(|package| package.count(tier))
            .sum()
    }

    pub(crate) fn total(&self) -> usize {
        self.packages
            .iter()
            .map(|package| package.findings.len())
            .sum()
    }

    pub(crate) fn fixable(&self) -> usize {
        let fixable = |f: &&Finding| matches!(&f.status, Status::Affected { channel, .. } if channel == "standard");
        self.packages
            .iter()
            .map(|p| p.findings.iter().filter(fixable).count())
            .sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Fail,
    NotAssessed,
    Pass,
    NotApplicable,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Check {
    pub(crate) title: String,
    pub(crate) severity: Rating,
    pub(crate) outcome: Outcome,
    #[serde(rename = "detail")]
    pub(crate) found: String,
    pub(crate) rationale: String,
    pub(crate) remediation: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Audit {
    #[serde(rename = "results")]
    pub(crate) checks: Vec<Check>,
}

impl Audit {
    pub(crate) fn count(&self, outcome: Outcome) -> usize {
        self.checks
            .iter()
            .filter(|check| check.outcome == outcome)
            .count()
    }
}

/// Replaces everything that could hide or reorder text. The table report does
/// the same.
fn clean(text: &str) -> String {
    let harmless = |c: char| {
        !(c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'))
    };
    text.chars()
        .map(|c| if harmless(c) { c } else { '\u{fffd}' })
        .collect()
}

fn clean_all(value: &mut Value) {
    match value {
        Value::String(text) => *text = clean(text),
        Value::Array(items) => items.iter_mut().for_each(clean_all),
        Value::Object(fields) => fields.values_mut().for_each(clean_all),
        _ => {}
    }
}

fn read<T: DeserializeOwned>(mut value: Value) -> Result<T, String> {
    clean_all(&mut value);
    serde_json::from_value(value).map_err(|error| format!("The report cannot be read: {error}"))
}

pub(crate) fn parse(json: &[u8]) -> Result<Value, String> {
    serde_json::from_slice(json).map_err(|error| format!("The report cannot be read: {error}"))
}

pub(crate) fn audit(value: Value) -> Result<Audit, String> {
    let mut audit: Audit = read(value)?;
    audit
        .checks
        .sort_by_key(|check| (check.outcome, std::cmp::Reverse(check.severity)));
    Ok(audit)
}

pub(crate) fn report(value: Value) -> Result<Report, String> {
    let raw: RawReport = read(value)?;
    let mut groups: BTreeMap<(String, String), Vec<Finding>> = BTreeMap::new();
    for finding in raw
        .findings
        .into_iter()
        .filter(|f| f.suppressed_by.is_none())
    {
        let key = (finding.source_package.clone(), finding.version.clone());
        groups.entry(key).or_default().push(finding);
    }
    let mut packages: Vec<Package> = groups
        .into_iter()
        .map(|((name, version), mut findings)| {
            // This keeps the order of the report within each tier.
            findings.sort_by_key(|f| f.priority.tier);
            let mut binaries: Vec<String> = findings
                .iter()
                .flat_map(|f| f.binaries.iter().cloned())
                .collect();
            binaries.sort();
            binaries.dedup();
            let remedy = findings
                .iter()
                .map(|f| remedy(&f.status))
                .min()
                .unwrap_or(Remedy::None);
            Package {
                name,
                version,
                binaries,
                findings,
                remedy,
            }
        })
        .collect();
    packages.sort_by(|a, b| {
        let key = |p: &Package| {
            (
                p.tier(),
                std::cmp::Reverse((p.count(p.tier()), p.worst())),
                p.remedy,
            )
        };
        key(a).cmp(&key(b)).then_with(|| a.name.cmp(&b.name))
    });
    let needs_admin = raw
        .gaps
        .iter()
        .any(|gap| matches!(gap, Gap::NeedsPrivilege { .. }))
        || raw.notes.iter().any(|note| note.contains("Run as root"));
    let installed = raw.installed_packages.min(MAX_PACKAGES);
    let assessed = raw.assessed_packages.min(installed);
    Ok(Report {
        census: census(&packages, installed, assessed),
        os: raw.os,
        kernel: raw.kernel,
        database: raw.database,
        installed,
        assessed,
        packages,
        outdated: raw.outdated,
        processor: raw
            .processor_flaws
            .into_iter()
            .filter(|f| f.state.starts_with("Vulnerable") || f.state.contains(": Vulnerable"))
            .map(|f| (f.name, f.state))
            .collect(),
        unchecked: unchecked(raw.gaps),
        notes: raw.notes,
        needs_admin,
    })
}

fn remedy(status: &Status) -> Remedy {
    match status {
        Status::Affected { channel, .. } if channel == "standard" => Remedy::Update,
        Status::Affected { .. } => Remedy::Subscription,
        Status::FixedPendingRestart { .. } => Remedy::Restart,
        Status::AffectedNoFix => Remedy::None,
    }
}

fn unchecked(gaps: Vec<Gap>) -> Vec<Unchecked> {
    let mut list = Vec::new();
    let mut origins: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut add = |title: String, detail: &str| {
        list.push(Unchecked {
            title,
            detail: detail.to_owned(),
            names: Vec::new(),
        });
    };
    for gap in gaps {
        match gap {
            Gap::NoFeed { package, origin } => origins.entry(origin).or_default().push(package),
            Gap::UnsupportedOs { name } => {
                add(
                    format!("{name} is not supported"),
                    "No packages were checked.",
                );
            }
            Gap::UnknownKernel { release } => add(
                format!("The running kernel, {release}"),
                "It was not installed by a package, so there is nothing to compare.",
            ),
            Gap::StaleFeed { source, age_days } => add(
                format!("The {source} data is {age_days} days old"),
                "Newer vulnerabilities are missing. Update the security data.",
            ),
            Gap::NoSignals => add(
                "Which vulnerabilities attackers use".to_owned(),
                "That data is missing, so priorities rest on severity alone.",
            ),
            Gap::EolRelease { ecosystem } => add(
                format!("{ecosystem} gets no more security updates"),
                "New vulnerabilities are neither fixed nor listed. Upgrade to a newer release.",
            ),
            Gap::NeedsPrivilege { check } => {
                let mut check = check;
                if let Some(first) = check.get_mut(0..1) {
                    first.make_ascii_uppercase();
                }
                add(check, "This needs administrator rights.");
            }
            Gap::ParseError { item, detail } => add(format!("Part of {item}"), &detail),
            Gap::Other => add(
                "Something else".to_owned(),
                "See the report in the terminal.",
            ),
        }
    }
    let mut origins: Vec<_> = origins.into_iter().collect();
    // A kernel matters more than anything else on this list.
    let is_kernel = |name: &String| name.starts_with("linux-image-") || name.starts_with("kernel-");
    origins
        .sort_by_key(|(_, names)| (!names.iter().any(is_kernel), std::cmp::Reverse(names.len())));
    list.extend(origins.into_iter().map(|(origin, mut names)| {
        names.sort_by_key(|name| (!is_kernel(name), name.clone()));
        let kernel = names.first().is_some_and(is_kernel);
        let count = match names.len() {
            1 => "1 package".to_owned(),
            n => format!("{} packages", number(n)),
        };
        Unchecked {
            title: format!("{count} from {origin}"),
            detail: if kernel {
                "This includes the kernel you are running. There is no security data for them."
            } else {
                "There is no security data for them."
            }
            .to_owned(),
            names,
        }
    }));
    list
}

/// `12345` as `12,345`.
pub(crate) fn number(n: usize) -> String {
    let digits = n.to_string();
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// `n` and a noun, such as `1 package` or `2 packages`.
pub(crate) fn count_of(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", number(n), if n == 1 { one } else { many })
}

/// RPM versions spell out that there is no epoch, which people do not.
pub(crate) fn short(version: &str) -> &str {
    version.strip_prefix("0:").unwrap_or(version)
}

pub(crate) fn age(days: u32) -> String {
    match days {
        0 => "today".to_owned(),
        1 => "yesterday".to_owned(),
        _ => format!("{days} days ago"),
    }
}

/// The page of the distribution about a vulnerability.
pub(crate) fn advisory_url(id: &str, ecosystem: Option<&str>) -> Option<String> {
    let number = id.strip_prefix("CVE-")?;
    let valid = number.len() <= 20 && number.bytes().all(|b| b.is_ascii_digit() || b == b'-');
    let base = match ecosystem?.split(':').next()? {
        "Ubuntu" => "https://ubuntu.com/security/",
        "Debian" => "https://security-tracker.debian.org/tracker/",
        "Alpine" => "https://security.alpinelinux.org/vuln/",
        "Red Hat" | "Rocky Linux" | "AlmaLinux" => "https://access.redhat.com/security/cve/",
        _ => return None,
    };
    valid.then(|| format!("{base}{id}"))
}

/// The command that updates a package, to be run by the user.
pub(crate) fn update_command(package: &Package, ecosystem: Option<&str>) -> Option<String> {
    // Names go into a command line, so nothing unusual may be in them.
    let plain = |name: &&String| {
        name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
    };
    if package.remedy != Remedy::Update || !package.binaries.iter().all(|name| plain(&name)) {
        return None;
    }
    let tool = match ecosystem?.split(':').next()? {
        "Ubuntu" | "Debian" => "sudo apt install --only-upgrade",
        "Red Hat" | "Rocky Linux" | "AlmaLinux" => "sudo dnf upgrade",
        "Alpine" => "sudo apk add --upgrade",
        _ => return None,
    };
    Some(format!("{tool} {}", package.binaries.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        parse(include_bytes!(
            "../../hostscan/tests/fixtures/expected.json"
        ))
        .unwrap()
    }

    /// The same file that the scanner's own test compares with its output.
    #[test]
    fn reads_the_reviewed_report() {
        let report = report(fixture()).unwrap();
        assert_eq!(report.os.name, "Debian GNU/Linux 12 (bookworm)");
        assert_eq!(report.total(), 3);
        // `libc-bin` and `libc6` come from the same source.
        assert_eq!(report.census.affected, [2, 1, 0, 1]);
        assert_eq!(report.census.clean + 4, report.assessed);
        assert_eq!(report.fixable(), 1);
        let packages: Vec<_> = report
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p.tier(), p.remedy))
            .collect();
        let expected = [
            ("glibc", Tier::ActNow, Remedy::None),
            ("openssl", Tier::High, Remedy::Update),
            ("zlib", Tier::Low, Remedy::None),
        ];
        assert_eq!(packages, expected);
        let openssl = &report.packages[1];
        let command = "sudo apt install --only-upgrade libssl3";
        assert_eq!(
            update_command(openssl, Some("Debian:12")).as_deref(),
            Some(command)
        );
        assert_eq!(update_command(&report.packages[0], Some("Debian:12")), None);
    }

    #[test]
    fn package_names_cannot_add_commands() {
        let mut report = report(fixture()).unwrap();
        for bad in ["a;reboot", "a b", "--force", "$(id)", "", "a\u{fffd}"] {
            report.packages[1].binaries = vec![bad.to_owned()];
            assert_eq!(
                update_command(&report.packages[1], Some("Debian:12")),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn text_cannot_hide_anything() {
        let mut value = fixture();
        value["os"]["name"] = "a\u{202e}b\nc\u{1b}[0m".into();
        assert_eq!(
            report(value).unwrap().os.name,
            "a\u{fffd}b\u{fffd}c\u{fffd}[0m"
        );
        assert!(report(Value::Null).is_err());
    }

    #[test]
    fn absurd_numbers_stay_within_bounds() {
        let mut value = fixture();
        value["installed_packages"] = u64::MAX.into();
        value["assessed_packages"] = u64::MAX.into();
        let report = report(value).unwrap();
        assert_eq!(report.installed, MAX_PACKAGES);
        assert_eq!(report.assessed, MAX_PACKAGES);
    }

    #[test]
    fn a_kernel_without_data_comes_first() {
        let gap = |package: &str, origin: &str| Gap::NoFeed {
            package: package.to_owned(),
            origin: origin.to_owned(),
        };
        let list = unchecked(vec![
            gap("b", "Docker"),
            gap("a", "Docker"),
            gap("z", "System76"),
            gap("linux-image-7", "System76"),
            gap("c", "Docker"),
        ]);
        let titles: Vec<_> = list.iter().map(|u| u.title.as_str()).collect();
        assert_eq!(
            titles,
            ["2 packages from System76", "3 packages from Docker"]
        );
        assert_eq!(list[0].names, ["linux-image-7", "z"]);
        assert!(list[0].detail.contains("kernel"));
    }

    #[test]
    fn links_lead_to_the_distribution_only() {
        let url = |id| advisory_url(id, Some("Ubuntu:24.04:LTS"));
        assert_eq!(
            url("CVE-2024-1").as_deref(),
            Some("https://ubuntu.com/security/CVE-2024-1")
        );
        for bad in ["USN-1", "CVE-2024-1/../x", "CVE-2024-1?a", "CVE-é"] {
            assert_eq!(url(bad), None, "{bad}");
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(
            [0, 999, 1000, 1234567].map(number),
            ["0", "999", "1,000", "1,234,567"]
        );
        assert_eq!(count_of(1, "check", "checks"), "1 check");
    }
}
