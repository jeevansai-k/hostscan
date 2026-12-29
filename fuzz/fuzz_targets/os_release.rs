//! Input is an os-release file.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let os = hs_inventory::parse_os_release(input).os();
    if let Some(ecosystem) = os.ecosystem {
        assert!(ecosystem.starts_with("Debian:") || ecosystem.starts_with("Ubuntu:"));
    }
});
