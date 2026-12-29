//! Input is a Makefile of the kernel, its configuration, and the memory map of
//! a process.

#![no_main]

use hs_kernel::{BuildFiles, Config, Modules};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let text = String::from_utf8_lossy(input);
    let mut files = BuildFiles::default();
    files.add("Kbuild", "obj-y += a/\n");
    files.add("a/Makefile", &text);
    files.add("a/b/Kbuild", &text);
    files.finish();
    let _ = (files.ways("a/x.c"), files.ways("a/b/x.c"));
    let _ = (Config::parse(input), Modules::parse(input));
    let _ = hs_inventory::parse_maps(input);
});
