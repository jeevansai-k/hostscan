//! Output for people.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use hs_types::{Applicability, Channel, Confidence, CoverageGap, Finding, Rating, Status, Tier};

use crate::Report;

/// Urgent findings shown one by one before the list is cut short.
const MAX_URGENT: usize = 20;
/// Longest list of names before it is cut short.
const MAX_NAMES: usize = 8;
/// Longest text in a column of a table.
const MAX_CELL: usize = 200;

/// Writes the report as text. Shows one line per package, or one per
/// vulnerability if `all` is set.
///
/// # Errors
///
/// Returns an error if `out` cannot be written.
pub fn render(report: &Report, all: bool, out: &mut dyn Write) -> io::Result<()> {
    let mut text = String::new();
    header(report, &mut text);
    let shown: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.suppressed_by.is_none())
        .collect();
    if shown.is_empty() {
        text.push_str("No known vulnerabilities in the packages that were assessed.\n");
    } else if all {
        vulnerabilities(&shown, &mut text);
    } else {
        urgent(&shown, &mut text);
        packages(&shown, &mut text);
    }
    let hidden = report.findings.len() - shown.len();
    if hidden > 0 {
        let _ = writeln!(
            text,
            "{hidden} more are hidden by exceptions. The JSON report lists them."
        );
    }
    processor(report, &mut text);
    restart(report, &mut text);
    coverage(report, &mut text);
    out.write_all(printable(&text).as_bytes())
}

/// Replaces everything that could control the terminal or reorder the text.
#[must_use]
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if is_harmless(c) { c } else { '\u{fffd}' })
        .collect()
}

pub(crate) fn is_harmless(c: char) -> bool {
    c == '\n'
        || !(c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}'))
}

/// Untrusted text inside a line must not start a new one.
pub(crate) fn line(text: &str) -> String {
    text.replace('\n', "\u{fffd}")
}

fn header(report: &Report, text: &mut String) {
    let _ = writeln!(text, "System    {}", line(&report.os.name));
    if let Some(kernel) = &report.kernel {
        let _ = writeln!(text, "Kernel    {}", line(kernel));
    }
    let _ = writeln!(
        text,
        "Database  {}, checked {}",
        report.database.source,
        days(report.database.age_days)
    );
    let _ = writeln!(
        text,
        "Assessed  {} of {} packages\n",
        report.assessed_packages, report.installed_packages
    );
}

fn days(age: u32) -> String {
    match age {
        0 => "today".to_owned(),
        1 => "yesterday".to_owned(),
        _ => format!("{age} days ago"),
    }
}

pub(crate) fn label(rating: Option<Rating>) -> &'static str {
    match rating {
        Some(Rating::Critical) => "critical",
        Some(Rating::High) => "high",
        Some(Rating::Medium) => "medium",
        Some(Rating::Low) => "low",
        Some(Rating::Negligible) => "negligible",
        None => "unscored",
    }
}

/// RPM advisories spell out that there is no epoch, which people do not.
fn short(version: &str) -> &str {
    version.strip_prefix("0:").unwrap_or(version)
}

fn action(status: &Status) -> String {
    match status {
        Status::Affected {
            fixed_in,
            channel: Channel::Standard,
        } => format!("update to {}", short(fixed_in)),
        Status::Affected {
            fixed_in,
            channel: Channel::UbuntuPro,
        } => format!("update to {} (needs Ubuntu Pro)", short(fixed_in)),
        Status::Affected {
            fixed_in,
            channel: Channel::ExtendedSupport,
        } => {
            format!("update to {} (needs extended support)", short(fixed_in))
        }
        Status::AffectedNoFix => "no fix yet".to_owned(),
        Status::FixedPendingRestart { installed, .. } => {
            format!("restart to use {}", short(installed))
        }
    }
}

fn priority(tier: Tier) -> &'static str {
    match tier {
        Tier::ActNow => "act now",
        Tier::High => "high",
        Tier::Planned => "planned",
        Tier::Low => "low",
    }
}

/// What needs attention first, and why.
fn urgent(findings: &[&Finding], text: &mut String) {
    for (tier, title) in [
        (Tier::ActNow, "ACT NOW: known to be exploited"),
        (
            Tier::High,
            "HIGH PRIORITY: likely to be exploited, or severe and reachable from outside",
        ),
    ] {
        let group: Vec<_> = findings
            .iter()
            .filter(|f| f.priority.tier == tier)
            .collect();
        if group.is_empty() {
            continue;
        }
        let _ = writeln!(text, "{title}");
        let rows: Vec<_> = group
            .iter()
            .take(MAX_URGENT)
            .map(|f| {
                let why = f.priority.reasons.join("; ");
                [
                    format!("  {}", f.id),
                    f.source_package.clone(),
                    action(&f.status),
                    why,
                ]
            })
            .collect();
        columns(&rows, text);
        if group.len() > MAX_URGENT {
            let _ = writeln!(
                text,
                "  and {} more. Use --all to list them.",
                group.len() - MAX_URGENT
            );
        }
        text.push('\n');
    }
}

fn vulnerabilities(findings: &[&Finding], text: &mut String) {
    let header = [
        "PRIORITY",
        "SEVERITY",
        "ID",
        "PACKAGE",
        "INSTALLED",
        "ACTION",
    ];
    let mut rows = vec![header.map(str::to_owned)];
    for finding in findings {
        let unsure = if finding.confidence == Confidence::Low {
            " (uncertain)"
        } else {
            ""
        };
        let code = match finding.applicability {
            Some(Applicability::NotPresent { .. }) => " (not in this kernel)",
            Some(Applicability::Loadable { .. }) => " (module not loaded)",
            _ => "",
        };
        rows.push([
            priority(finding.priority.tier).to_owned(),
            label(finding.rating).to_owned(),
            finding.id.clone(),
            finding.source_package.clone(),
            short(&finding.version).to_owned(),
            action(&finding.status) + unsure + code,
        ]);
    }
    columns(&rows, text);
}

fn packages(findings: &[&Finding], text: &mut String) {
    // Findings are sorted by urgency, so packages keep that order.
    let mut order = Vec::new();
    let mut groups: BTreeMap<(&str, &str), Vec<&Finding>> = BTreeMap::new();
    for finding in findings {
        let key = (finding.source_package.as_str(), finding.version.as_str());
        groups
            .entry(key)
            .or_insert_with(|| {
                order.push(key);
                Vec::new()
            })
            .push(finding);
    }

    let mut rows =
        vec![["PACKAGE", "INSTALLED", "FOUND", "BY SEVERITY", "FIXABLE"].map(str::to_owned)];
    for key in &order {
        let Some(group) = groups.get(key) else {
            continue;
        };
        let mut counts: BTreeMap<_, usize> = BTreeMap::new();
        for finding in group {
            *counts.entry(std::cmp::Reverse(finding.rating)).or_default() += 1;
        }
        let severities: Vec<_> = counts
            .iter()
            .map(|(rating, count)| format!("{count} {}", label(rating.0)))
            .collect();
        rows.push([
            key.0.to_owned(),
            short(key.1).to_owned(),
            group.len().to_string(),
            severities.join(", "),
            fixable(group),
        ]);
    }
    columns(&rows, text);
    let _ = writeln!(
        text,
        "\n{} vulnerabilities in {} source packages. Use --all to list each one.",
        findings.len(),
        order.len()
    );
}

/// How many findings each kind of action would resolve.
fn fixable(group: &[&Finding]) -> String {
    let count = |wanted: fn(&Status) -> bool| group.iter().filter(|f| wanted(&f.status)).count();
    let parts = [
        (
            count(|s| {
                matches!(
                    s,
                    Status::Affected {
                        channel: Channel::Standard,
                        ..
                    }
                )
            }),
            "by updating",
        ),
        (
            count(|s| {
                matches!(
                    s,
                    Status::Affected {
                        channel: Channel::UbuntuPro,
                        ..
                    }
                )
            }),
            "with Ubuntu Pro",
        ),
        (
            count(|s| {
                matches!(
                    s,
                    Status::Affected {
                        channel: Channel::ExtendedSupport,
                        ..
                    }
                )
            }),
            "with extended support",
        ),
        (
            count(|s| matches!(s, Status::FixedPendingRestart { .. })),
            "by restarting",
        ),
    ];
    let parts: Vec<_> = parts
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, how)| format!("{n} {how}"))
        .collect();
    if parts.is_empty() {
        "none yet".to_owned()
    } else {
        parts.join(", ")
    }
}

/// Untrusted text in a table. Very long text would make every row as wide, and
/// Rust stops the program if a column is wider than 65,535 characters.
fn cell(text: &str) -> String {
    match text.char_indices().nth(MAX_CELL) {
        Some((end, _)) => line(text.get(..end).unwrap_or_default()) + "…",
        None => line(text),
    }
}

fn columns<const N: usize>(rows: &[[String; N]], text: &mut String) {
    let rows: Vec<_> = rows
        .iter()
        .map(|row| row.each_ref().map(|text| cell(text)))
        .collect();
    let mut widths = [0; N];
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    for row in &rows {
        let cells: String = row
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:width$}  "))
            .collect();
        let _ = writeln!(text, "{}", cells.trim_end());
    }
}

/// Flaws of the processor that nothing protects against.
fn processor(report: &Report, text: &mut String) {
    let open: Vec<_> = report
        .processor_flaws
        .iter()
        .filter(|flaw| flaw.is_open())
        .collect();
    if open.is_empty() {
        return;
    }
    text.push_str("\nPROCESSOR: flaws that the kernel does not fully protect against\n");
    let rows: Vec<_> = open
        .iter()
        .map(|flaw| [format!("  {}", flaw.name), flaw.state.clone()])
        .collect();
    columns(&rows, text);
}

/// Programs that have not noticed an update yet.
fn restart(report: &Report, text: &mut String) {
    if report.outdated.is_empty() {
        return;
    }
    text.push_str("\nRESTART: these programs still use files from before an update\n");
    let name = |path: &str| path.rsplit('/').next().unwrap_or(path).to_owned();
    let rows: Vec<_> = report
        .outdated
        .iter()
        .map(|old| {
            let mut files: Vec<_> = old.files.iter().take(MAX_NAMES).map(|f| name(f)).collect();
            if old.files.len() > MAX_NAMES {
                files.push(format!("and {} more", old.files.len() - MAX_NAMES));
            }
            let pids: Vec<_> = old.pids.iter().take(3).map(u32::to_string).collect();
            let more = if old.pids.len() > 3 { ", …" } else { "" };
            [
                format!("  {}", old.program),
                format!("process {}{more}", pids.join(", ")),
                files.join(", "),
            ]
        })
        .collect();
    columns(&rows, text);
}

fn coverage(report: &Report, text: &mut String) {
    let mut no_feed: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut other = Vec::new();
    for gap in &report.gaps {
        match gap {
            CoverageGap::NoFeed {
                package, origin, ..
            } => {
                no_feed.entry(origin).or_default().insert(package);
            }
            CoverageGap::UnsupportedOs { name } => {
                other.push(format!(
                    "{name} is not supported, so no packages were assessed"
                ));
            }
            CoverageGap::UnknownKernel { release } => {
                other.push(format!(
                    "the running kernel {release} was not installed by a package"
                ));
            }
            CoverageGap::StaleFeed { source, age_days } => {
                other.push(format!(
                    "the {source} advisories are {age_days} days old; run `hostscan-db update`"
                ));
            }
                        CoverageGap::NoSignals => other.push(
                "data about exploited vulnerabilities is missing, so priorities rest on severity; run `hostscan-db signals`"
                    .to_owned(),
            ),
            CoverageGap::EolRelease { ecosystem } => {
                other.push(format!("{ecosystem} no longer receives security updates"));
            }
            CoverageGap::NeedsPrivilege { check } => other.push(format!("{check} needs root")),
            CoverageGap::ParseError { item, detail } => other.push(format!("{item}: {detail}")),
        }
    }
    if !report.gaps.is_empty() {
        text.push_str("\nNOT ASSESSED (this does not mean they are safe)\n");
        for (origin, packages) in no_feed {
            let _ = writeln!(
                text,
                "  {} from {}: {}",
                packages.len(),
                line(origin),
                names(&packages)
            );
        }
        for item in other {
            let _ = writeln!(text, "  {}", line(&item));
        }
    }
    if !report.notes.is_empty() {
        text.push_str("\nNOTES\n");
        for note in &report.notes {
            let _ = writeln!(text, "  {}", line(note));
        }
    }
}

fn names(names: &BTreeSet<&str>) -> String {
    // A kernel without an answer matters more than anything else on this list.
    let is_kernel = |name: &str| {
        ["kernel-", "linux-image-", "linux-lts", "linux-virt"]
            .iter()
            .any(|p| name.starts_with(p))
    };
    let (kernels, others): (Vec<&str>, Vec<&str>) = names.iter().partition(|name| is_kernel(name));
    let shown: Vec<_> = kernels
        .iter()
        .chain(&others)
        .take(MAX_NAMES)
        .map(|name| line(name))
        .collect();
    let more = names.len() - shown.len();
    let suffix = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    shown.join(", ") + &suffix
}

#[cfg(test)]
mod tests {
    use hs_types::{Os, Severity};

    use super::*;
    use crate::{Database, render_json};

    fn report() -> Report {
        let finding = |id: &str, rating, status| Finding {
            id: id.to_owned(),
            advisories: vec![format!("DEBIAN-{id}")],
            source_package: "openssl".to_owned(),
            version: "1".to_owned(),
            binaries: vec!["libssl3".to_owned()],
            status,
            severity: Severity::default(),
            rating,
            confidence: Confidence::High,
            reasons: vec![],
            applicability: None,
            priority: hs_types::Priority::default(),
            suppressed_by: None,
        };
        let fix = |channel| Status::Affected {
            fixed_in: "2".to_owned(),
            channel,
        };
        let database = Database {
            source: "Debian".to_owned(),
            age_days: 1,
            ..Database::default()
        };
        let mut report = Report::new(
            Os {
                name: "Evil\u{1b}[2J\nOS".to_owned(),
                ..Os::default()
            },
            None,
            database,
        );
        report.findings = vec![
            finding("CVE-1", Some(Rating::High), fix(Channel::Standard)),
            finding("CVE-2", Some(Rating::High), fix(Channel::UbuntuPro)),
            finding("CVE-3", None, Status::AffectedNoFix),
            finding("CVE-4", None, Status::AffectedNoFix),
        ];
        report.findings[0].priority.tier = Tier::ActNow;
        report.findings[0].priority.reasons = vec!["known to be exploited".to_owned()];
        report.findings[3].suppressed_by = Some("risk accepted".to_owned());
        report.gaps = vec![CoverageGap::NoFeed {
            package: "a\u{202e}b".to_owned(),
            version: "1".to_owned(),
            origin: "Docker".to_owned(),
        }];
        report
    }

    fn text(all: bool) -> String {
        let mut out = Vec::new();
        render(&report(), all, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn summarises_by_package() {
        let expected = "\
System    Evil\u{fffd}[2J\u{fffd}OS
Database  Debian, checked yesterday
Assessed  0 of 0 packages

ACT NOW: known to be exploited
  CVE-1  openssl  update to 2  known to be exploited

PACKAGE  INSTALLED  FOUND  BY SEVERITY         FIXABLE
openssl  1          3      2 high, 1 unscored  1 by updating, 1 with Ubuntu Pro

3 vulnerabilities in 1 source packages. Use --all to list each one.
1 more are hidden by exceptions. The JSON report lists them.

NOT ASSESSED (this does not mean they are safe)
  1 from Docker: a\u{fffd}b
";
        assert_eq!(text(false), expected);
    }

    #[test]
    fn lists_each_vulnerability() {
        let text = text(true);
        assert!(
            text.contains(
                "low       high      CVE-2  openssl  1          update to 2 (needs Ubuntu Pro)\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("low       unscored  CVE-3  openssl  1          no fix yet\n"),
            "{text}"
        );
    }

    #[test]
    fn json_is_stable_and_escaped() {
        let mut out = Vec::new();
        render_json(&report(), &mut out).unwrap();
        assert!(!out.contains(&0x1b));
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["format"], 1);
        assert_eq!(json["findings"][1]["status"]["channel"], "ubuntu_pro");
        assert_eq!(json["findings"][2]["status"]["state"], "affected_no_fix");
        assert_eq!(json["gaps"][0]["gap"], "no_feed");
        assert_eq!(json["findings"][0]["rating"], "high");
    }

    #[test]
    fn a_kernel_without_a_feed_comes_first() {
        let many: Vec<String> = (0..20).map(|n| format!("a{n}")).collect();
        let set = many
            .iter()
            .map(String::as_str)
            .chain(["kernel-core"])
            .collect();
        let text = names(&set);
        assert!(text.starts_with("kernel-core, a0, "), "{text}");
        assert!(text.ends_with(" and 13 more"), "{text}");
    }
}
