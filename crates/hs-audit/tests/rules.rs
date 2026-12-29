//! Runs every built-in rule on a system that passes, one that fails, and one
//! where it does not apply.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use hs_audit::{Outcome, Target, built_in_rules, evaluate, parse_rules};
use hs_fsroot::Root;
use hs_types::{Inventory, Listener, Os, Package, Protocol, Provenance, Scheme};

/// A system, described by lines. `path = content` creates a file, `path mode
/// 644` sets its permissions, and `socket ADDRESS` opens a port. `offline`
/// stands for a disk that is not running, and `other` for another distribution.
type System = &'static [&'static str];

struct Case {
    id: &'static str,
    pass: System,
    fail: System,
    not_applicable: System,
}

macro_rules! case {
    ($id:literal, $pass:expr, $fail:expr, $not_applicable:expr) => {
        Case {
            id: $id,
            pass: &$pass,
            fail: &$fail,
            not_applicable: &$not_applicable,
        }
    };
}

const CASES: &[Case] = &[
    case!(
        "ssh-root-login",
        ["etc/ssh/sshd_config = "],
        ["etc/ssh/sshd_config = PermitRootLogin yes"],
        []
    ),
    case!(
        "ssh-empty-passwords",
        ["etc/ssh/sshd_config = "],
        ["etc/ssh/sshd_config = permitemptypasswords Yes"],
        []
    ),
    case!(
        "ssh-password-login",
        ["etc/ssh/sshd_config = PasswordAuthentication no"],
        ["etc/ssh/sshd_config = "],
        []
    ),
    case!(
        "ssh-host-based-login",
        ["etc/ssh/sshd_config = "],
        ["etc/ssh/sshd_config = HostbasedAuthentication=yes"],
        []
    ),
    case!(
        "ssh-user-environment",
        ["etc/ssh/sshd_config = "],
        ["etc/ssh/sshd_config = PermitUserEnvironment LANG"],
        []
    ),
    case!(
        "ssh-auth-attempts",
        ["etc/ssh/sshd_config = MaxAuthTries 3"],
        ["etc/ssh/sshd_config = MaxAuthTries 20"],
        []
    ),
    case!(
        "kernel-pointer-hiding",
        ["proc/sys/kernel/kptr_restrict = 2"],
        ["proc/sys/kernel/kptr_restrict = 0"],
        []
    ),
    case!(
        "kernel-log-access",
        ["proc/sys/kernel/dmesg_restrict = 1"],
        ["proc/sys/kernel/dmesg_restrict = 0"],
        []
    ),
    case!(
        "kernel-address-randomisation",
        ["proc/sys/kernel/randomize_va_space = 2"],
        ["proc/sys/kernel/randomize_va_space = 1"],
        []
    ),
    case!(
        "kernel-process-tracing",
        ["proc/sys/kernel/yama/ptrace_scope = 1"],
        ["proc/sys/kernel/yama/ptrace_scope = 0"],
        []
    ),
    case!(
        "kernel-unprivileged-bpf",
        ["proc/sys/kernel/unprivileged_bpf_disabled = 2"],
        ["proc/sys/kernel/unprivileged_bpf_disabled = 0"],
        []
    ),
    case!(
        "fs-protected-hardlinks",
        ["proc/sys/fs/protected_hardlinks = 1"],
        ["proc/sys/fs/protected_hardlinks = 0"],
        []
    ),
    case!(
        "fs-protected-symlinks",
        ["proc/sys/fs/protected_symlinks = 1"],
        ["proc/sys/fs/protected_symlinks = 0"],
        []
    ),
    case!(
        "fs-suid-core-dumps",
        ["proc/sys/fs/suid_dumpable = 2"],
        ["proc/sys/fs/suid_dumpable = 1"],
        []
    ),
    case!(
        "net-icmp-redirects",
        ["proc/sys/net/ipv4/conf/all/accept_redirects = 0"],
        ["proc/sys/net/ipv4/conf/all/accept_redirects = 1"],
        []
    ),
    case!(
        "net-syn-cookies",
        ["proc/sys/net/ipv4/tcp_syncookies = 1"],
        ["proc/sys/net/ipv4/tcp_syncookies = 0"],
        ["proc/sys/net/ipv4/tcp_syncookies = 0", "offline"]
    ),
    case!(
        "file-shadow",
        ["etc/shadow = ", "etc/shadow mode 640"],
        ["etc/shadow = ", "etc/shadow mode 644"],
        []
    ),
    case!(
        "file-passwd",
        ["etc/passwd = ", "etc/passwd mode 644"],
        ["etc/passwd = ", "etc/passwd mode 664"],
        []
    ),
    case!(
        "file-sudoers",
        ["etc/sudoers = ", "etc/sudoers mode 440"],
        ["etc/sudoers = ", "etc/sudoers mode 640"],
        []
    ),
    case!(
        "file-sshd-config",
        ["etc/ssh/sshd_config = ", "etc/ssh/sshd_config mode 600"],
        ["etc/ssh/sshd_config = ", "etc/ssh/sshd_config mode 646"],
        []
    ),
    case!(
        "mount-shared-memory",
        ["proc/mounts = tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0"],
        ["proc/mounts = tmpfs /dev/shm tmpfs rw,nosuid 0 0"],
        ["proc/mounts = /dev/sda1 / ext4 rw 0 0"]
    ),
    case!(
        "boot-cpu-mitigations",
        ["proc/cmdline = root=/dev/sda1 quiet"],
        ["proc/cmdline = quiet mitigations=off"],
        ["proc/cmdline = mitigations=off", "offline"]
    ),
    case!(
        "net-exposed-databases",
        ["socket 127.0.0.1:6379", "socket 0.0.0.0:22"],
        ["socket 0.0.0.0:6379"],
        ["offline"]
    ),
    case!(
        "suid-unowned",
        [
            "proc/mounts = ",
            "usr/bin/sudo = ",
            "usr/bin/sudo mode 4755",
            "var/lib/docker/x = ",
            "var/lib/docker/x mode 4755",
            "var/lib/dpkg/info/tool.list = /bin/sudo"
        ],
        [
            "proc/mounts = ",
            "opt/backdoor = ",
            "opt/backdoor mode 4755",
            "var/lib/dpkg/info/tool.list = /bin/sudo"
        ],
        ["other"]
    ),
    case!(
        "sudo-without-password",
        ["etc/sudoers = root ALL=(ALL) ALL"],
        [
            "etc/sudoers = @includedir /etc/sudoers.d",
            "etc/sudoers.d/90-cloud = bob ALL=(ALL) NOPASSWD:ALL"
        ],
        []
    ),
];

/// Builds the system and returns the outcome of each rule.
fn run(rules: &str, system: System) -> Vec<(String, Outcome)> {
    let dir = tempfile::tempdir().unwrap();
    let mut listeners = Vec::new();
    for line in system {
        if let Some(address) = line.strip_prefix("socket ") {
            let address = address.parse().unwrap();
            listeners.push(Listener {
                protocol: Protocol::Tcp,
                address,
                program: None,
                package: None,
            });
        } else if let Some((path, mode)) = line.split_once(" mode ") {
            let mode = fs::Permissions::from_mode(u32::from_str_radix(mode, 8).unwrap());
            fs::set_permissions(dir.path().join(path), mode).unwrap();
        } else if let Some((path, content)) = line.split_once(" = ") {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content.to_owned() + "\n").unwrap();
        }
    }
    let live = !system.contains(&"offline");
    let ecosystem = if system.contains(&"other") {
        "Another:1"
    } else {
        "Debian:12"
    };
    let package = Package {
        scheme: Scheme::Deb,
        name: "tool".to_owned(),
        version: "1".to_owned(),
        arch: "amd64".to_owned(),
        source_name: "tool".to_owned(),
        source_version: "1".to_owned(),
        module_stream: None,
        provenance: Provenance::Unknown,
        provenance_confidence: hs_types::Confidence::Low,
    };
    let inventory = Inventory {
        os: Os {
            name: "test".to_owned(),
            ecosystem: Some(ecosystem.to_owned()),
            codename: String::new(),
            minor_ecosystem: None,
        },
        packages: vec![package],
        listeners: live.then_some(listeners),
        ..Inventory::default()
    };
    // The files belong to whoever runs the test, not to root.
    let me = fs::metadata(dir.path()).unwrap().uid();
    let rules = parse_rules(&rules.replace("owner = 0", &format!("owner = {me}"))).unwrap();
    let root = Root::open(dir.path()).unwrap();
    evaluate(
        &rules,
        &Target {
            root: &root,
            inventory: &inventory,
            live,
        },
    )
    .into_iter()
    .map(|result| (result.id, result.outcome))
    .collect()
}

fn built_in(id: &str, system: System) -> Outcome {
    let results = run(include_str!("../rules.toml"), system);
    results.into_iter().find(|(rule, _)| rule == id).unwrap().1
}

#[test]
fn every_rule_passes_fails_and_steps_aside() {
    let rules: BTreeSet<_> = built_in_rules()
        .unwrap()
        .into_iter()
        .map(|rule| rule.id)
        .collect();
    let tested: BTreeSet<_> = CASES.iter().map(|case| case.id.to_owned()).collect();
    assert_eq!(rules, tested);

    for case in CASES {
        let outcome = built_in(case.id, case.pass);
        assert!(
            matches!(outcome, Outcome::Pass(_)),
            "{} should pass: {outcome:?}",
            case.id
        );
        let outcome = built_in(case.id, case.fail);
        assert!(
            matches!(outcome, Outcome::Fail(_)),
            "{} should fail: {outcome:?}",
            case.id
        );
        let outcome = built_in(case.id, case.not_applicable);
        assert!(
            matches!(outcome, Outcome::NotApplicable(_)),
            "{} should not apply: {outcome:?}",
            case.id
        );
    }
}

/// How the SSH server reads its configuration, seen through one option.
#[test]
fn ssh_rules_follow_the_server() {
    let check = |system: System| built_in("ssh-root-login", system);
    // The first value wins, also across files.
    let outcome = check(&["etc/ssh/sshd_config = PermitRootLogin no\nPermitRootLogin yes"]);
    assert_eq!(
        outcome,
        Outcome::Pass("PermitRootLogin no (/etc/ssh/sshd_config:1)".to_owned())
    );
    let outcome = check(&[
        "etc/ssh/sshd_config = Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no",
        "etc/ssh/sshd_config.d/20.conf = PermitRootLogin no",
        "etc/ssh/sshd_config.d/10.conf = PermitRootLogin yes",
        "etc/ssh/sshd_config.d/05.bak = PermitRootLogin no",
    ]);
    assert_eq!(
        outcome,
        Outcome::Fail("PermitRootLogin yes (/etc/ssh/sshd_config.d/10.conf:1)".to_owned())
    );

    // A block for some connections makes the answer depend on who connects.
    let outcome = check(&[
        "etc/ssh/sshd_config = PermitRootLogin no\nMatch Address 10.0.0.0/8\n PermitRootLogin yes",
    ]);
    assert!(
        matches!(&outcome, Outcome::NotAssessed(why) if why.contains("sshd_config:3")),
        "{outcome:?}"
    );
    // Unless it does not matter.
    let outcome = check(&["etc/ssh/sshd_config = Match User a\n PermitRootLogin no"]);
    assert!(matches!(outcome, Outcome::Pass(_)), "{outcome:?}");
    let outcome =
        check(&["etc/ssh/sshd_config = PermitRootLogin yes\nMatch User a\n PermitRootLogin no"]);
    assert!(matches!(outcome, Outcome::Fail(_)), "{outcome:?}");
    // `Match all` ends a block. A block in an included file ends with the file.
    let outcome = check(&["etc/ssh/sshd_config = Match User a\nMatch all\nPermitRootLogin yes"]);
    assert!(matches!(outcome, Outcome::Fail(_)), "{outcome:?}");
    let outcome = check(&[
        "etc/ssh/sshd_config = Include x\nPermitRootLogin yes",
        "etc/ssh/x = Match User a",
    ]);
    assert!(matches!(outcome, Outcome::Fail(_)), "{outcome:?}");
}

#[test]
fn what_cannot_be_determined_is_not_a_pass() {
    for (id, system) in [
        (
            "ssh-root-login",
            &["etc/ssh/sshd_config = Include /etc/*/x"][..],
        ),
        (
            "ssh-root-login",
            &["etc/ssh/sshd_config = Include sshd_config"],
        ),
        (
            "ssh-auth-attempts",
            &["etc/ssh/sshd_config = MaxAuthTries many"],
        ),
        (
            "sudo-without-password",
            &["etc/sudoers = @include /etc/sudoers"],
        ),
        (
            "kernel-pointer-hiding",
            &["proc/sys/kernel/kptr_restrict = "],
        ),
    ] {
        let outcome = built_in(id, Box::leak(system.to_vec().into_boxed_slice()));
        assert!(
            matches!(outcome, Outcome::NotAssessed(_)),
            "{id} {system:?}: {outcome:?}"
        );
    }
}

#[test]
fn kernel_settings_must_survive_a_restart() {
    const LIVE: &str = "proc/sys/kernel/kptr_restrict = 1";
    let check = |system: System| built_in("kernel-pointer-hiding", system);
    let outcome = check(&[LIVE, "etc/sysctl.d/50.conf = kernel/kptr_restrict=0"]);
    assert_eq!(
        outcome,
        Outcome::Fail(
            "kernel.kptr_restrict is 1, but /etc/sysctl.d/50.conf sets 0 at the next boot"
                .to_owned()
        )
    );
    // /etc hides a file of the same name, and later names win.
    let outcome = check(&[
        LIVE,
        "usr/lib/sysctl.d/50.conf = kernel.kptr_restrict = 0",
        "etc/sysctl.d/50.conf = # nothing",
    ]);
    assert!(matches!(outcome, Outcome::Pass(_)), "{outcome:?}");
    let outcome = check(&[
        LIVE,
        "usr/lib/sysctl.d/10.conf = kernel.kptr_restrict = 0",
        "etc/sysctl.d/90.conf = -kernel.kptr_restrict = 1",
    ]);
    assert_eq!(
        outcome,
        Outcome::Pass("kernel.kptr_restrict is 1".to_owned())
    );
}

#[test]
fn invalid_rules_are_rejected() {
    let rule = |probe: &str, expect: &str| {
        format!(
            "schema = 1\n[[rule]]\nid = \"a\"\nrevision = 1\ntitle = \"t\"\nseverity = \"low\"\nplatforms = [\"*\"]\nrationale = \"r\"\nremediation = \"m\"\nprobe = {probe}\nexpect = {expect}\n"
        )
    };
    let sysctl = r#"{ type = "sysctl", key = "a.b" }"#;
    let valid = rule(sysctl, r#"{ op = "at_least", value = 1 }"#);
    assert!(parse_rules(&valid).is_ok());
    for bad in [
        String::new(),
        "schema = 2".to_owned(),
        valid.replace("severity = \"low\"", "severity = \"huge\""),
        valid.replace("revision = 1", ""),
        valid.replace("title", "tittle"),
        valid.clone() + valid.strip_prefix("schema = 1\n").unwrap(),
        // Rules cannot run commands or leave /proc/sys.
        rule(r#"{ type = "command", run = "id" }"#, r#"{ op = "empty" }"#),
        rule(
            r#"{ type = "sysctl", key = "../../etc/shadow" }"#,
            r#"{ op = "at_least", value = 1 }"#,
        ),
        rule(
            r#"{ type = "sysctl", key = "a..b" }"#,
            r#"{ op = "at_least", value = 1 }"#,
        ),
        rule(
            r#"{ type = "sysctl", key = "a", extra = 1 }"#,
            r#"{ op = "at_least", value = 1 }"#,
        ),
        // These would always pass or never.
        rule(sysctl, r#"{ op = "empty" }"#),
        rule(
            r#"{ type = "file_mode", path = "/a", owner = 0 }"#,
            r#"{ op = "mode_within", mode = "rw" }"#,
        ),
        rule(
            r#"{ type = "suid_unowned", exclude_paths = [] }"#,
            r#"{ op = "at_least", value = 1 }"#,
        ),
    ] {
        assert!(parse_rules(&bad).is_err(), "{bad}");
    }
}

/// Ten files, each naming the next one ten times, would be read ten billion
/// times. The depth alone does not stop this.
#[test]
fn includes_cannot_multiply() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("etc/ssh")).unwrap();
    for (main, folder, word) in [
        ("etc/ssh/sshd_config", "etc/ssh", "Include"),
        ("etc/sudoers", "etc", "@include"),
    ] {
        for level in 0..10 {
            let name = if level == 0 {
                main.to_owned()
            } else {
                format!("{folder}/l{level}")
            };
            let line = format!("{word} l{}\n", level + 1);
            fs::write(dir.path().join(name), line.repeat(10)).unwrap();
        }
        fs::write(dir.path().join(folder).join("l10"), "").unwrap();
    }
    let root = Root::open(dir.path()).unwrap();
    let inventory = Inventory {
        os: Os {
            ecosystem: Some("Debian:12".to_owned()),
            ..Os::default()
        },
        ..Inventory::default()
    };
    let target = Target {
        root: &root,
        inventory: &inventory,
        live: false,
    };
    let results = evaluate(&built_in_rules().unwrap(), &target);
    let stopped = results.iter().filter(|result| {
        matches!(&result.outcome, Outcome::NotAssessed(why) if why.contains("too many files"))
    });
    // Six rules about SSH and one about sudo.
    assert_eq!(stopped.count(), 7, "{results:#?}");
}
