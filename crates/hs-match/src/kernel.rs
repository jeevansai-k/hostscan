//! Kernel packages need special treatment.
//!
//! Several kernels can be installed, but only the running one matters. Each
//! kernel source also builds packages such as `linux-libc-dev`, which contain
//! no kernel, so that kernel vulnerabilities do not apply to them.

use hs_types::{Confidence, CoverageGap, Inventory, Package, Scheme, Status, StoreError};
use hs_vercmp::compare;

use crate::{Assessment, Group, Scope, assess as assess_group, no_feed};

/// Alpine packages that contain a kernel. Others with similar names, such as
/// `linux-pam`, do not.
const ALPINE_KERNELS: [&str; 6] = [
    "linux-asahi",
    "linux-edge",
    "linux-lts",
    "linux-rpi",
    "linux-stable",
    "linux-virt",
];

/// Whether the package is built from the source of a Linux kernel.
pub(crate) fn is_kernel(package: &Package) -> bool {
    let source = package.source_name.as_str();
    match package.scheme {
        Scheme::Deb => {
            is_image(package)
                || source == "linux"
                || source.starts_with("linux-signed")
                || (source.starts_with("linux-")
                    && [
                        "linux-modules-",
                        "linux-headers-",
                        "linux-tools-",
                        "linux-buildinfo-",
                    ]
                    .iter()
                    .any(|prefix| package.name.starts_with(prefix)))
        }
        Scheme::Rpm => source == "kernel" || source.starts_with("kernel-rt"),
        Scheme::Apk => ALPINE_KERNELS.contains(&source),
    }
}

/// Whether the package contains a kernel.
fn is_image(package: &Package) -> bool {
    let name = package.name.as_str();
    match package.scheme {
        // Metapackages such as `linux-image-generic` only depend on one, and
        // have no digit after the prefix.
        Scheme::Deb => name
            .strip_prefix("linux-image-unsigned-")
            .or_else(|| name.strip_prefix("linux-image-"))
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit())),
        // `kernel-core`, or `kernel-rt-core` for a variant. The packages that
        // end in `-modules-core` hold drivers.
        Scheme::Rpm => {
            name.starts_with("kernel-") && name.ends_with("-core") && !name.contains("modules")
        }
        Scheme::Apk => ALPINE_KERNELS.contains(&name),
    }
}

/// Source name and version as advisories write them. Signed images come from a
/// separate source, such as `linux-signed-amd64`, that advisories never name.
fn advisory_source(package: &Package) -> (String, &str) {
    let source = package.source_name.as_str();
    let Some(rest) = source
        .strip_prefix("linux-signed")
        .filter(|_| package.scheme == Scheme::Deb)
    else {
        return (source.to_owned(), &package.source_version);
    };
    let name = match rest {
        "" | "-amd64" | "-arm64" | "-i386" => "linux".to_owned(),
        flavour => format!("linux{flavour}"),
    };
    // Debian's signed source has its own version scheme. The binary does not.
    (name, &package.version)
}

/// Assesses the kernel that matters and explains what was left out.
pub(crate) fn assess(
    inventory: &Inventory,
    kernels: &[(usize, &Package)],
    scope: &Scope<'_>,
    covered: bool,
    result: &mut Assessment,
) -> Result<(), StoreError> {
    let images: Vec<_> = kernels
        .iter()
        .filter(|(_, package)| is_image(package))
        .collect();
    let mut confidence = Confidence::High;
    let chosen = match &inventory.running_kernel {
        Some(running) => match running.package {
            Some(index) => images
                .iter()
                .find(|(i, _)| *i == index)
                .map(|(_, package)| *package),
            None => {
                result.gaps.push(CoverageGap::UnknownKernel {
                    release: running.release.clone(),
                });
                None
            }
        },
        // Not a live system. The newest kernel is the one it would boot.
        None => {
            confidence = Confidence::Medium;
            images.iter().map(|(_, package)| *package).reduce(|a, b| {
                let newer = compare(b.scheme, &b.version, &a.version);
                if newer.is_ok_and(std::cmp::Ordering::is_gt) {
                    b
                } else {
                    a
                }
            })
        }
    };

    let ecosystem = scope.ecosystem;
    if let Some(package) = chosen {
        if let Some(gap) = no_feed(package, ecosystem, covered) {
            result.gaps.push(gap);
        } else {
            let (source, version) = advisory_source(package);
            let group = Group {
                source: &source,
                version,
                confidence: confidence.min(package.provenance_confidence),
                binaries: vec![package],
            };
            let mut findings = assess_group(scope, &group, &mut result.gaps)?;
            // A fixed kernel may already be installed, waiting for a restart.
            let newer: Vec<_> = images
                .iter()
                .map(|(_, other)| (advisory_source(other), other))
                .filter(|((name, _), other)| {
                    *name == source && no_feed(other, ecosystem, covered).is_none()
                })
                .map(|((_, version), _)| version)
                .collect();
            for finding in &mut findings {
                let Status::Affected { fixed_in, .. } = &finding.status else {
                    continue;
                };
                let fixed = newer.iter().find(|v| {
                    compare(package.scheme, v, fixed_in).is_ok_and(std::cmp::Ordering::is_ge)
                });
                if let Some(installed) = fixed {
                    finding.status = Status::FixedPendingRestart {
                        fixed_in: fixed_in.clone(),
                        installed: (*installed).to_owned(),
                    };
                }
            }
            result.findings.extend(findings);
            if package.scheme == Scheme::Apk {
                result.gaps.push(CoverageGap::NoFeed {
                    package: package.name.clone(),
                    version: package.version.clone(),
                    origin: "Alpine, which lists hardly any kernel vulnerabilities".to_owned(),
                });
            } else {
                result.assessed_packages += 1;
            }
        }
        if inventory.running_kernel.is_none() {
            result.notes.push(format!(
                "This is not the live system, so the newest installed kernel was assessed: {}",
                package.name
            ));
        }
    }

    let others: Vec<_> = images
        .iter()
        .filter(|(_, package)| chosen.is_none_or(|chosen| chosen.name != package.name))
        .map(|(_, package)| package.name.as_str())
        .collect();
    if !others.is_empty() {
        result.notes.push(format!(
            "Installed kernels that are not in use were not assessed: {}",
            others.join(", ")
        ));
    }
    let without_image = kernels.len() - images.len();
    if without_image > 0 {
        result.notes.push(format!(
            "{without_image} packages are built from kernel source but contain no kernel, such as headers and tools. Kernel vulnerabilities do not apply to them."
        ));
    }
    Ok(())
}
