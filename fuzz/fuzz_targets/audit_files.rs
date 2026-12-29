//! Input is an SSH server or sudo configuration, and a sysctl file.

#![no_main]

use std::sync::LazyLock;

use hs_audit::{Rule, Target, built_in_rules, evaluate};
use hs_fsroot::Root;
use hs_types::{Inventory, Os};
use libfuzzer_sys::fuzz_target;

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let mut rules = built_in_rules().unwrap();
    // These read other files, which only costs time here.
    rules.retain(|rule| !["suid-unowned", "net-exposed-databases"].contains(&rule.id.as_str()));
    rules
});

fuzz_target!(|input: &[u8]| {
    let dir = std::path::Path::new("/dev/shm/hostscan-fuzz");
    for folder in ["etc/ssh", "etc/sysctl.d", "proc/sys/kernel"] {
        std::fs::create_dir_all(dir.join(folder)).unwrap();
    }
    for file in [
        "etc/ssh/sshd_config",
        "etc/sudoers",
        "etc/sysctl.d/a.conf",
        "proc/cmdline",
        "proc/mounts",
        "proc/sys/kernel/kptr_restrict",
    ] {
        std::fs::write(dir.join(file), input).unwrap();
    }
    let os = Os {
        ecosystem: Some("Debian:12".into()),
        ..Os::default()
    };
    let inventory = Inventory {
        os,
        ..Inventory::default()
    };
    let root = Root::open(dir).unwrap();
    let _ = evaluate(
        &RULES,
        &Target {
            root: &root,
            inventory: &inventory,
            live: true,
        },
    );
});
