//! Collects from directory trees that imitate a system.

// Not covered by the exemption for test functions, because these are helpers.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use hs_fsroot::Root;
use hs_inventory::collect;
use hs_types::{Confidence, CoverageGap, Inventory, Provenance};

const LISTS: &str = "var/lib/apt/lists";

fn write(root: &Path, path: &str, content: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn package(name: &str, source: &str, version: &str) -> String {
    format!(
        "Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nSource: {source}\nMaintainer: Ubuntu Kernel Team <kernel-team@lists.ubuntu.com>\nVersion: {version}\n\n"
    )
}

/// A Pop!_OS system. It gets its kernel from its own repository, under the name
/// Ubuntu uses.
fn pop() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "etc/os-release",
        "ID=pop\nPRETTY_NAME=Pop\nUBUNTU_CODENAME=noble\n",
    );
    let installed = [
        package("linux-image-7.3.9-generic", "linux", "7.3.9-1~24.04"),
        package("linux-image-7.1.5-generic", "linux", "7.1.5-1~24.04"),
        package("linux-libc-dev", "linux", "6.8.0-31.31"),
        package("libssl3t64", "openssl", "3.0.13-0ubuntu3"),
        package("outdated", "outdated", "1.0-1"),
        package("docker-ce", "docker-ce", "5:27.0"),
        package("old-jammy", "old-jammy", "1"),
        package("by-hand", "by-hand", "1"),
    ];
    write(root, "var/lib/dpkg/status", &installed.concat());

    let list = |repo: &str, origin: &str, codename: &str, packages: &[String]| {
        let release = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: {origin}\nCodename: {codename}\n"
        );
        write(root, &format!("{LISTS}/{repo}_InRelease"), &release);
        write(
            root,
            &format!("{LISTS}/{repo}_main_binary-amd64_Packages"),
            &packages.concat(),
        );
    };
    list(
        "pop_release_dists_noble",
        "pop-os-release",
        "noble",
        &[package(
            "linux-image-7.3.9-generic",
            "linux",
            "7.3.9-1~24.04",
        )],
    );
    list(
        "pop_ubuntu_dists_noble",
        "Ubuntu",
        "noble",
        &[
            package("linux-image-6.8.0-31-generic", "linux", "6.8.0-31.31"),
            package("linux-libc-dev", "linux", "6.8.0-31.31"),
            package("libssl3t64", "openssl", "3.0.13-0ubuntu3"),
        ],
    );
    list(
        "pop_ubuntu_dists_noble-updates",
        "Ubuntu",
        "noble",
        &[package("outdated", "outdated", "1.0-1.1")],
    );
    list(
        "docker_dists_noble",
        "Docker",
        "noble",
        &[package("docker-ce", "docker-ce", "5:29.0")],
    );
    list(
        "mirror_dists_jammy",
        "Ubuntu",
        "jammy",
        &[package("old-jammy", "old-jammy", "1")],
    );
    dir
}

fn provenance(inventory: &Inventory, name: &str) -> (String, Confidence) {
    let package = inventory.packages.iter().find(|p| p.name == name).unwrap();
    let text = match &package.provenance {
        Provenance::Distro { ecosystem } => ecosystem.clone(),
        Provenance::ThirdParty { origin } => format!("third party: {origin}"),
        Provenance::Unknown => "unknown".to_owned(),
    };
    (text, package.provenance_confidence)
}

#[test]
fn tells_distribution_packages_from_others() {
    let dir = pop();
    let inventory = collect(&Root::open(dir.path()).unwrap()).unwrap();
    assert_eq!(inventory.os.ecosystem.as_deref(), Some("Ubuntu:24.04:LTS"));
    assert_eq!(inventory.gaps, []);
    let ubuntu = "Ubuntu:24.04:LTS";
    let cases = [
        // Same source name as Ubuntu's kernel, but another vendor's build.
        (
            "linux-image-7.3.9-generic",
            "third party: pop-os-release",
            Confidence::High,
        ),
        // No longer in any list, and both sides offer the source `linux`.
        ("linux-image-7.1.5-generic", "unknown", Confidence::Low),
        ("linux-libc-dev", ubuntu, Confidence::High),
        ("libssl3t64", ubuntu, Confidence::High),
        ("outdated", ubuntu, Confidence::Medium),
        ("docker-ce", "third party: Docker", Confidence::Medium),
        ("old-jammy", "third party: Ubuntu jammy", Confidence::High),
        ("by-hand", "unknown", Confidence::Low),
    ];
    for (name, origin, confidence) in cases {
        assert_eq!(
            provenance(&inventory, name),
            (origin.to_owned(), confidence),
            "{name}"
        );
    }
    // The kernel of the machine running this test is not the one in the tree.
    assert_eq!(inventory.running_kernel, None);
}

#[test]
fn assumes_the_distribution_when_there_are_no_lists() {
    let dir = pop();
    fs::remove_dir_all(dir.path().join(LISTS)).unwrap();
    let root = Root::open(dir.path()).unwrap();
    let expected = ("Ubuntu:24.04:LTS".to_owned(), Confidence::Medium);
    assert_eq!(provenance(&collect(&root).unwrap(), "libssl3t64"), expected);

    write(dir.path(), &format!("{LISTS}/x_Packages.lz4"), "");
    let inventory = collect(&root).unwrap();
    assert_eq!(provenance(&inventory, "libssl3t64"), expected);
    assert!(matches!(
        inventory.gaps[..],
        [CoverageGap::ParseError { .. }]
    ));
}

#[test]
fn reports_what_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = Root::open(dir.path()).unwrap();
    assert!(
        collect(&root)
            .unwrap_err()
            .to_string()
            .contains("/etc/os-release")
    );

    write(
        dir.path(),
        "etc/os-release",
        "ID=fedora\nPRETTY_NAME=Fedora",
    );
    let gaps = collect(&root).unwrap().gaps;
    assert_eq!(
        gaps,
        [CoverageGap::UnsupportedOs {
            name: "Fedora".to_owned()
        }]
    );

    write(dir.path(), "etc/os-release", "ID=debian\nVERSION_ID=12");
    assert!(
        collect(&root)
            .unwrap_err()
            .to_string()
            .contains("dpkg/status")
    );
}
