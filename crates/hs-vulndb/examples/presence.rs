//! Prints for each kernel CVE whether a kernel contains its code, to compare
//! the answers with the modules that the kernel really has.
//!
//! Usage: `presence kernel.db CONFIG PROC_MODULES RELEASE ARCH < cves`

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, stdin};
use std::path::Path;

use hs_kernel::{Config, Kernel, Modules, Version, assess};
use hs_vulndb::KernelDb;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [db, config, modules, release, arch] = args.as_slice() else {
        eprintln!("usage: presence kernel.db CONFIG PROC_MODULES RELEASE ARCH < cves");
        return;
    };
    let db = KernelDb::open(Path::new(db)).unwrap();
    let kernel = Kernel {
        config: Config::parse(&std::fs::read(config).unwrap()),
        modules: Modules::parse(&std::fs::read(modules).unwrap()),
        machine: Kernel::machine(arch),
        version: Version::parse(release),
        close_to_upstream: !release.contains(".el"),
    };
    for cve in stdin().lock().lines() {
        let cve = cve.unwrap();
        let files = db.files(&cve).unwrap();
        println!("{cve}\t{:?}", assess(&files, &kernel, db.versions()));
    }
}
