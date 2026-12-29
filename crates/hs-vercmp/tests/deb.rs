//! Fixed cases and general properties of Debian version ordering.

use std::cmp::Ordering::{self, Equal, Greater, Less};

use hs_vercmp::{Scheme, VersionError, compare};
use proptest::prelude::*;

fn deb(a: &str, b: &str) -> Result<Ordering, VersionError> {
    compare(Scheme::Deb, a, b)
}

#[test]
fn orders_known_cases() {
    let cases = [
        // Tilde sorts before everything, including the end of the string.
        ("1.0~rc1", Less, "1.0"),
        ("1.0~~", Less, "1.0~"),
        ("1.0-1~deb12u1", Less, "1.0-1"),
        ("1.0", Greater, "1.0-~1"),
        // Epoch.
        ("1:0.9", Greater, "2.0"),
        ("0:1.0", Equal, "1.0"),
        ("1:2:3", Greater, "1:2"),
        // Revision. A missing one equals zero.
        ("1.0-0", Equal, "1.0"),
        ("1.0-1+b1", Greater, "1.0-1"),
        ("1.2.3-1", Less, "1.2.3-1.1"),
        ("1-2-3", Greater, "1-2"),
        ("2.0-1ubuntu1", Greater, "2.0-1build1"),
        // Security updates.
        ("3.0.11-1~deb12u1", Less, "3.0.11-1~deb12u2"),
        ("1.0-1ubuntu0.1", Greater, "1.0-1"),
        // Numbers compare by value, at any length.
        ("1.01", Equal, "1.1"),
        ("1.10", Greater, "1.9"),
        (
            "99999999999999999999999999",
            Greater,
            "99999999999999999999999998",
        ),
        // Letters sort before other characters.
        ("1.0a", Less, "1.0+"),
        ("1.0.0", Greater, "1.0"),
        // Forbidden by policy, but dpkg accepts it.
        ("1.0_1", Greater, "1.0"),
    ];
    for (a, expected, b) in cases {
        assert_eq!(deb(a, b), Ok(expected), "{a} vs {b}");
        assert_eq!(deb(b, a), Ok(expected.reverse()), "{b} vs {a}");
    }
}

#[test]
fn rejects_malformed_versions() {
    let cases = [
        ("", VersionError::Empty),
        ("1 2", VersionError::InvalidCharacter),
        (" 1", VersionError::InvalidCharacter),
        ("1\0", VersionError::InvalidCharacter),
        ("1.0é", VersionError::InvalidCharacter),
        (":1", VersionError::InvalidEpoch),
        ("a:1", VersionError::InvalidEpoch),
        ("+1:1", VersionError::InvalidEpoch),
        ("-1:1", VersionError::InvalidEpoch),
        ("2147483648:1", VersionError::InvalidEpoch),
        ("99999999999999999999:1", VersionError::InvalidEpoch),
        ("1:", VersionError::EmptyUpstream),
        ("-1", VersionError::EmptyUpstream),
        ("1:-1", VersionError::EmptyUpstream),
        ("1-", VersionError::EmptyRevision),
        ("-", VersionError::EmptyRevision),
    ];
    for (bad, expected) in cases {
        assert_eq!(deb(bad, "1"), Err(expected), "{bad:?} on the left");
        assert_eq!(deb("1", bad), Err(expected), "{bad:?} on the right");
    }
    assert_eq!(deb("2147483647:1", "1"), Ok(Greater));
}

/// Valid versions from a small alphabet, so that near-equal pairs are common.
fn version() -> impl Strategy<Value = String> {
    "([0-2]:)?[0-2][0-2ab.+~]{0,5}(-[0-2ab.+~]{1,3})?"
}

proptest! {
    #[test]
    fn never_panics(a in any::<String>(), b in any::<String>()) {
        let _ = deb(&a, &b);
    }

    #[test]
    fn equals_itself(a in version()) {
        prop_assert_eq!(deb(&a, &a), Ok(Equal));
    }

    #[test]
    fn swapping_reverses_the_order(a in version(), b in version()) {
        prop_assert_eq!(deb(&a, &b)?, deb(&b, &a)?.reverse());
    }

    #[test]
    fn is_transitive(mut v in prop::array::uniform3(version())) {
        v.sort_by(|a, b| deb(a, b).unwrap());
        prop_assert_ne!(deb(&v[0], &v[1])?, Greater);
        prop_assert_ne!(deb(&v[1], &v[2])?, Greater);
        prop_assert_ne!(deb(&v[0], &v[2])?, Greater);
    }

    #[test]
    fn tilde_suffix_sorts_before(a in version()) {
        prop_assert_eq!(deb(&format!("{a}~"), &a), Ok(Less));
    }
}
