//! Finds the package that installed the running kernel.

use hs_fsroot::Root;
use hs_types::{Package, ProcessorFlaw, RunningKernel, Scheme};

use crate::MIB;
use crate::owners::file_list;

/// Reads the release of the running kernel and looks for its package.
pub(crate) fn running(root: &Root, packages: &[Package]) -> Option<RunningKernel> {
    let content = root.read("/proc/sys/kernel/osrelease", 4096).ok()?;
    let release = String::from_utf8_lossy(&content).trim().to_owned();
    if release.is_empty() {
        return None;
    }
    let package = packages
        .iter()
        .position(|package| provides(root, package, &release));
    // Alpine keeps one kernel of each flavour, as in `6.6.7-0-lts`.
    let is_alpine = package
        .and_then(|index| packages.get(index))
        .is_some_and(|package| package.scheme == Scheme::Apk);
    let flavour = release.rsplit('-').next().filter(|_| is_alpine);
    let config = [
        format!("/boot/config-{release}"),
        format!("/lib/modules/{release}/config"),
    ]
    .iter()
    .chain(&flavour.map(|flavour| format!("/boot/config-{flavour}")))
    .find_map(|path| root.read(path, MIB).ok())
    .unwrap_or_default();
    Some(RunningKernel {
        package,
        config,
        modules: root.read("/proc/modules", MIB).unwrap_or_default(),
        live_patches: live_patches(root),
        processor_flaws: processor_flaws(root),
        release,
    })
}

/// Names of the patches that are active.
fn live_patches(root: &Root) -> Vec<String> {
    const DIRECTORY: &str = "/sys/kernel/livepatch";
    let mut patches = root.list(DIRECTORY).unwrap_or_default();
    patches.retain(|name| {
        root.read(&format!("{DIRECTORY}/{name}/enabled"), 4096)
            .is_ok_and(|content| content.starts_with(b"1"))
    });
    patches.sort();
    patches
}

fn processor_flaws(root: &Root) -> Vec<ProcessorFlaw> {
    const DIRECTORY: &str = "/sys/devices/system/cpu/vulnerabilities";
    let mut names = root.list(DIRECTORY).unwrap_or_default();
    names.sort();
    let state = |name: String| {
        let content = root.read(&format!("{DIRECTORY}/{name}"), 4096).ok()?;
        let state = String::from_utf8_lossy(&content).trim().to_owned();
        Some(ProcessorFlaw { name, state })
    };
    names.into_iter().filter_map(state).collect()
}

fn provides(root: &Root, package: &Package, release: &str) -> bool {
    match package.scheme {
        // The file list settles it, but reading all of them is slow. Every
        // kernel package has the release in its name.
        Scheme::Deb => {
            package.name.starts_with("linux-image-")
                && package.name.ends_with(release)
                && owns(root, package, release)
        }
        // `5.14.0-427.13.1.el9_4.x86_64`, followed by `+rt` for some variants.
        Scheme::Rpm => {
            let (build, variant) = release.split_once('+').unwrap_or((release, ""));
            let name = match variant {
                "" => "kernel-core".to_owned(),
                variant => format!("kernel-{variant}-core"),
            };
            let version = package
                .version
                .split_once(':')
                .map_or("", |(_, version)| version);
            package.name == name && build == format!("{version}.{}", package.arch)
        }
        // `6.6.7-0-lts` is version 6.6.7-r0 of linux-lts.
        Scheme::Apk => {
            let mut parts = release.rsplitn(3, '-');
            let (flavour, revision, version) = (parts.next(), parts.next(), parts.next());
            flavour
                .zip(revision)
                .zip(version)
                .is_some_and(|((flavour, revision), version)| {
                    package.name == format!("linux-{flavour}")
                        && package.version == format!("{version}-r{revision}")
                })
        }
    }
}

fn owns(root: &Root, package: &Package, release: &str) -> bool {
    let image = format!("/boot/vmlinuz-{release}");
    file_list(root, package).is_some_and(|list| {
        list.split(|c| *c == b'\n')
            .any(|line| line == image.as_bytes())
    })
}
