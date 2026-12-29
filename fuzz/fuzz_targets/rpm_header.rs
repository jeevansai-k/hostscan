//! Input is one header from an RPM database.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let _ = hs_inventory::parse_header(input);
});
