//! Fixed cases and general properties of RPM and Alpine version ordering.
//! `ci/test-version-order.sh` compares both with the real programs.

use std::cmp::Ordering::{Equal, Greater, Less};

use hs_vercmp::{Scheme, compare};
use proptest::prelude::*;

#[test]
fn orders_rpm_versions() {
    let cases = [
        // A missing epoch is zero.
        ("1:1.0-1", Greater, "2.0-1"),
        ("0:1.0-1", Equal, "1.0-1"),
        // Tilde sorts before the end, caret after it but before more.
        ("1.0~rc1-1", Less, "1.0-1"),
        ("1.0^git1-1", Greater, "1.0-1"),
        ("1.0^git1-1", Less, "1.0.1-1"),
        // Separators only separate.
        ("1.0-1", Equal, "1_0-1"),
        ("1.05-1", Equal, "1.5-1"),
        ("1.10-1", Greater, "1.9-1"),
        // Numbers are newer than letters.
        ("1.1-1", Greater, "1.a-1"),
        // The release counts only if both have one.
        ("1.0-2", Greater, "1.0-1"),
        ("1.0-2", Equal, "1.0"),
        ("3.0.7-24.el9", Less, "3.0.7-28.el9_4"),
        ("5.14.0-362.el9", Less, "5.14.0-427.13.1.el9_4"),
        ("28.el9", Less, "28.el9_4"),
    ];
    for (a, expected, b) in cases {
        assert_eq!(compare(Scheme::Rpm, a, b), Ok(expected), "{a} vs {b}");
        assert_eq!(
            compare(Scheme::Rpm, b, a),
            Ok(expected.reverse()),
            "{b} vs {a}"
        );
    }
    for bad in [
        "",
        ":1-1",
        "a:1-1",
        "1:-1",
        "-1",
        "1-",
        "1 2-1",
        "4294967296:1-1",
        "1é-1",
    ] {
        assert!(compare(Scheme::Rpm, bad, "1-1").is_err(), "{bad:?}");
    }
}

#[test]
fn orders_apk_versions() {
    let ascending = [
        "1.0_alpha",
        "1.0_alpha2",
        "1.0_beta",
        "1.0_pre",
        "1.0_rc1",
        "1.0",
        "1.0-r0",
        "1.0-r1",
        "1.0-r10",
        "1.0_cvs",
        "1.0_svn",
        "1.0_git20240101",
        "1.0_hg",
        "1.0_p1",
        "1.0_p9",
        "1.0_p10",
        "1.0a",
        "1.0b",
        "1.0.1",
        "1.05",
        "1.1",
        "1.9",
        "1.10",
        "2",
    ];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            assert_eq!(compare(Scheme::Apk, a, b), Ok(i.cmp(&j)), "{a} vs {b}");
        }
    }
    for bad in [
        "", "a", "1.", ".1", "1..2", "1_", "1_x", "1-1", "1-r", "1-r1-r2", "1ab", "1a.2", "1 ",
        "1.0A", "1~", "1~xyz",
    ] {
        assert!(compare(Scheme::Apk, bad, "1").is_err(), "{bad:?}");
    }
}

fn version(scheme: Scheme) -> BoxedStrategy<String> {
    if scheme == Scheme::Rpm {
        "([01]:)?[0-2a.~^]{0,4}[0-2]-[0-2a.~^]{0,3}[0-2]".boxed()
    } else {
        "[0-2](\\.0?[0-2]){0,2}[ab]?(_(alpha|rc|git|p)[12]?){0,2}(-r[0-2])?".boxed()
    }
}

fn three() -> impl Strategy<Value = (Scheme, [String; 3])> {
    prop_oneof![Just(Scheme::Rpm), Just(Scheme::Apk)]
        .prop_flat_map(|s| (Just(s), prop::array::uniform3(version(s))))
}

proptest! {
    #[test]
    fn never_panics(a in any::<String>(), b in any::<String>()) {
        let _ = compare(Scheme::Rpm, &a, &b);
        let _ = compare(Scheme::Apk, &a, &b);
    }

    #[test]
    fn is_an_order((scheme, mut v) in three()) {
        let order = |a: &str, b: &str| compare(scheme, a, b).unwrap();
        prop_assert_eq!(order(&v[0], &v[0]), Equal);
        prop_assert_eq!(order(&v[0], &v[1]), order(&v[1], &v[0]).reverse());
        v.sort_by(|a, b| order(a, b));
        prop_assert_ne!(order(&v[0], &v[2]), Greater, "{:?}", v);
    }
}
