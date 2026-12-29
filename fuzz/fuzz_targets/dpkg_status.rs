//! Input is a dpkg status file. Package lists use the same syntax.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let (packages, _) = hs_inventory::parse_status(input);
    for package in packages {
        assert!(!package.name.is_empty() && !package.version.is_empty());
        assert!(!package.source_name.is_empty() && !package.source_version.is_empty());
    }
});
