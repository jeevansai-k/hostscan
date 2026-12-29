//! Puts severities from different sources on one scale.

use cvss::Cvss;
use hs_types::{Rating, Severity};

/// Prefers the vendor's rating, because it reflects how the distribution
/// builds and ships the package. Falls back to CVSS.
pub(crate) fn rate(severity: &Severity) -> Option<Rating> {
    severity.vendor.as_deref().and_then(vendor).or_else(|| {
        let vector: Cvss = severity.cvss_vector.as_deref()?.parse().ok()?;
        Some(match vector.severity() {
            cvss::Severity::None => Rating::Negligible,
            cvss::Severity::Low => Rating::Low,
            cvss::Severity::Medium => Rating::Medium,
            cvss::Severity::High => Rating::High,
            cvss::Severity::Critical => Rating::Critical,
        })
    })
}

/// Debian, Ubuntu and Red Hat terms. Others, such as "not yet assigned", say
/// nothing.
fn vendor(term: &str) -> Option<Rating> {
    match term.to_ascii_lowercase().as_str() {
        "unimportant" | "negligible" => Some(Rating::Negligible),
        "low" => Some(Rating::Low),
        "medium" | "moderate" => Some(Rating::Medium),
        "high" | "important" => Some(Rating::High),
        "critical" => Some(Rating::Critical),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_the_vendor_and_falls_back_to_cvss() {
        const HIGH: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
        const V4: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        let cases = [
            (Some("low"), Some(HIGH), Some(Rating::Low)),
            (Some("unimportant"), Some(HIGH), Some(Rating::Negligible)),
            (Some("not yet assigned"), Some(HIGH), Some(Rating::High)),
            (Some("end-of-life"), None, None),
            (Some("Important"), None, Some(Rating::High)),
            (Some("Moderate"), Some(HIGH), Some(Rating::Medium)),
            (None, Some(V4), Some(Rating::Critical)),
            (None, Some("CVSS:9.9/nonsense"), None),
            (None, None, None),
        ];
        for (vendor, cvss, expected) in cases {
            let owned = |text: Option<&str>| text.map(str::to_owned);
            let severity = Severity {
                vendor: owned(vendor),
                cvss_vector: owned(cvss),
            };
            assert_eq!(rate(&severity), expected, "{severity:?}");
        }
    }
}
