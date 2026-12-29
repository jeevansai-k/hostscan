//! Input is three versions, one on each line. Any order must be consistent.

#![no_main]

use std::cmp::Ordering;

use hs_vercmp::{Scheme, compare};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let mut lines = input.splitn(3, '\n');
    let mut next = || lines.next().unwrap_or_default();
    let (a, b, c) = (next(), next(), next());
    for scheme in [Scheme::Deb, Scheme::Rpm, Scheme::Apk] {
        let (Ok(ab), Ok(ba)) = (compare(scheme, a, b), compare(scheme, b, a)) else {
            assert_eq!(compare(scheme, a, b).is_ok(), compare(scheme, b, a).is_ok());
            continue;
        };
        assert_eq!(ab, ba.reverse());
        assert_eq!(compare(scheme, a, a), Ok(Ordering::Equal));
        if ab == Ordering::Less {
            if compare(scheme, b, c) == Ok(Ordering::Less) {
                assert_eq!(compare(scheme, a, c), Ok(Ordering::Less));
            }
        }
    }
});
