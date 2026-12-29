//! Input is one advisory of Red Hat in CSAF VEX format.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    if let Ok(advisory) = hs_feeds::parse_vex(input) {
        assert!(!advisory.affected.is_empty());
    }
});
