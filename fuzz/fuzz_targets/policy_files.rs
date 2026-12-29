//! Input is a rule file, a suppression file or an OpenVEX document.

#![no_main]

use hs_policy::{Exceptions, days_since_epoch};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let _ = hs_audit::parse_rules(input);
    let mut exceptions = Exceptions::default();
    let _ = exceptions.add_suppressions(input);
    let _ = exceptions.add_vex(input);
    let _ = days_since_epoch(input);
});
