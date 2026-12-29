//! Sorts findings into tiers. Each one lists the facts that decided its tier,
//! so that a reader can disagree with it.

use std::collections::BTreeMap;

use hs_types::{Applicability, Finding, Inventory, Protocol, Rating, Status, Tier};

/// EPSS scores from here on count as "likely to be exploited".
const EPSS_HIGH: f64 = 0.10;

/// For each source package, the addresses where one of its programs accepts
/// connections from other machines.
pub type Exposure = BTreeMap<String, Vec<String>>;

/// Works out the exposure of each source package.
#[must_use]
pub fn exposure(inventory: &Inventory) -> Exposure {
    let mut exposure = Exposure::new();
    for listener in inventory
        .listeners
        .iter()
        .flatten()
        .filter(|l| l.is_exposed())
    {
        let package = listener
            .package
            .and_then(|index| inventory.packages.get(index));
        if let Some(package) = package {
            let protocol = match listener.protocol {
                Protocol::Tcp => "tcp",
                Protocol::Udp => "udp",
            };
            let addresses = exposure.entry(package.source_name.clone()).or_default();
            let address = format!("{} {protocol}", listener.address);
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    exposure
}

/// Sets the tier of each finding from its `epss` and `kev_added` values, its
/// rating and the exposure, then sorts by urgency.
pub fn prioritise(findings: &mut [Finding], exposure: &Exposure) {
    for finding in &mut *findings {
        let exposed_on = exposure
            .get(&finding.source_package)
            .cloned()
            .unwrap_or_default();
        finding.priority.exposed_on = exposed_on;
        let (mut tier, mut reasons) = tier(finding);
        // The vulnerability still counts. Working out what a kernel contains is
        // not certain enough to dismiss it.
        if let Some(Applicability::NotPresent { reason }) = &finding.applicability {
            tier = match tier {
                Tier::ActNow => Tier::High,
                Tier::High => Tier::Planned,
                Tier::Planned | Tier::Low => Tier::Low,
            };
            reasons.push(format!(
                "this kernel seems to leave the code out ({reason})"
            ));
        }
        finding.priority.tier = tier;
        finding.priority.reasons = reasons;
    }
    findings.sort_by(|a, b| {
        let key = |f: &Finding| (f.priority.tier, f.priority.exposed_on.is_empty());
        let epss = |f: &Finding| f.priority.epss.unwrap_or(0.0);
        let rating = |f: &Finding| f.rating.unwrap_or(Rating::Medium);
        key(a)
            .cmp(&key(b))
            .then_with(|| epss(b).total_cmp(&epss(a)))
            .then_with(|| rating(b).cmp(&rating(a)))
            .then_with(|| (&a.source_package, &a.id).cmp(&(&b.source_package, &b.id)))
    });
}

/// The first tier whose condition holds, with the facts behind it.
fn tier(finding: &Finding) -> (Tier, Vec<String>) {
    let priority = &finding.priority;
    let exposed = priority
        .exposed_on
        .first()
        .map(|address| format!("accepts connections on {address}"));

    if let Some(added) = &priority.kev_added {
        let mut reasons = vec![format!("known to be exploited (CISA KEV, since {added})")];
        reasons.extend(exposed);
        return (Tier::ActNow, reasons);
    }

    let mut reasons = Vec::new();
    if let Some(epss) = priority.epss.filter(|epss| *epss >= EPSS_HIGH) {
        reasons.push(format!(
            "{:.0}% chance of exploitation within 30 days (EPSS)",
            epss * 100.0
        ));
    }
    let severe = finding.rating >= Some(Rating::High);
    match exposed {
        Some(exposed) if severe => reasons.push(format!("severe, and it {exposed}")),
        _ => {}
    }
    if !reasons.is_empty() {
        return (Tier::High, reasons);
    }

    // Unscored counts as medium, so that it is not overlooked.
    let matters = finding.rating.unwrap_or(Rating::Medium) >= Rating::Medium;
    let has_fix = !matches!(finding.status, Status::AffectedNoFix);
    match (matters, has_fix) {
        (true, true) => (
            Tier::Planned,
            vec!["at least medium severity, and a fix exists".to_owned()],
        ),
        (true, false) => (Tier::Low, vec!["no fix exists yet".to_owned()]),
        (false, _) => (Tier::Low, vec!["low severity".to_owned()]),
    }
}
