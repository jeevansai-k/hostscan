//! Input is the list of installed packages of Alpine.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let (packages, _) = hs_inventory::parse_installed(input, "Alpine:v3.23");
    assert!(packages.iter().all(|package| !package.name.is_empty()));
});
