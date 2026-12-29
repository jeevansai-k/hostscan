//! When releases stop getting free security updates.
//!
//! After that date the advisories go quiet, which looks like good news.

use hs_policy::days_since_epoch;

/// Last day of support. Debian dates include long-term support, Ubuntu dates
/// are for standard support. Releases that are not listed are not judged.
const END_OF_SUPPORT: [(&str, &str); 28] = [
    ("AlmaLinux:9", "2032-05-31"),
    ("AlmaLinux:10", "2035-05-31"),
    ("Alpine:v3.18", "2025-05-09"),
    ("Alpine:v3.19", "2025-11-01"),
    ("Alpine:v3.20", "2026-04-01"),
    ("Alpine:v3.21", "2026-11-01"),
    ("Alpine:v3.22", "2027-05-01"),
    ("Alpine:v3.23", "2027-11-01"),
    ("Alpine:v3.24", "2028-06-01"),
    ("Alpine:v3.25", "2028-11-01"),
    ("Red Hat:9", "2032-05-31"),
    ("Red Hat:10", "2035-05-31"),
    ("Rocky Linux:9", "2032-05-31"),
    ("Rocky Linux:10", "2035-05-31"),
    ("Debian:10", "2024-06-30"),
    ("Debian:11", "2026-08-31"),
    ("Debian:12", "2028-06-30"),
    ("Debian:13", "2030-06-30"),
    ("Ubuntu:16.04:LTS", "2021-04-30"),
    ("Ubuntu:18.04:LTS", "2023-05-31"),
    ("Ubuntu:20.04:LTS", "2025-05-31"),
    ("Ubuntu:22.04:LTS", "2027-04-30"),
    ("Ubuntu:24.04:LTS", "2029-04-30"),
    ("Ubuntu:24.10", "2025-07-31"),
    ("Ubuntu:25.04", "2026-01-31"),
    ("Ubuntu:25.10", "2026-07-31"),
    ("Ubuntu:26.04:LTS", "2031-04-30"),
    ("Ubuntu:26.10", "2027-07-31"),
];

/// Whether support for `ecosystem` ended before `today`, in days since 1970.
pub(crate) fn has_ended(ecosystem: &str, today: u64) -> bool {
    let end = END_OF_SUPPORT.iter().find(|(name, _)| *name == ecosystem);
    end.and_then(|(_, date)| days_since_epoch(date))
        .is_some_and(|end| today > end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_ends_after_the_last_day() {
        let last = days_since_epoch("2026-08-31").unwrap();
        assert!(!has_ended("Debian:11", last));
        assert!(has_ended("Debian:11", last + 1));
        assert!(!has_ended("Debian:99", u64::MAX));
        assert!(
            END_OF_SUPPORT
                .iter()
                .all(|(_, date)| days_since_epoch(date).is_some())
        );
    }
}
