//! Finds the distribution, installed packages, their origin and the running
//! kernel.
//!
//! All input is treated as hostile. Anything that cannot be read becomes a
//! [`CoverageGap`], so that it shows up in the report.

mod apk;
mod apt;
mod deb822;
mod dpkg;
mod kernel;
mod old_files;
mod os_release;
mod owners;
mod rpm;
mod sockets;
mod sqlite_wal;

use std::fmt;
use std::io;

use hs_fsroot::Root;
use hs_types::{CoverageGap, Inventory, Package};

pub use apk::parse_installed;
pub use dpkg::parse_status;
pub use old_files::parse_maps;
pub use os_release::{OsRelease, parse_os_release};
pub use owners::{canonical, find_owners};
pub use rpm::{Header, parse_header};
pub use sockets::{SOCKET_TASK, socket_task};
pub use sqlite_wal::apply as apply_wal;

const MIB: u64 = 1024 * 1024;
/// Longest name or version of a package. Real ones stay far below this.
const MAX_TEXT: usize = 1024;
/// Longest description of a problem, which can quote a name.
const MAX_DETAIL: usize = 200;

/// The inventory could not be collected at all.
#[derive(Debug)]
pub struct InventoryError {
    path: String,
    source: io::Error,
}

impl fmt::Display for InventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot read {}: {}", self.path, self.source)
    }
}

impl std::error::Error for InventoryError {}

/// Comparing versions of many megabytes takes gigabytes of memory.
fn is_plausible(package: &Package) -> bool {
    [
        &package.name,
        &package.version,
        &package.arch,
        &package.source_name,
        &package.source_version,
    ]
    .iter()
    .all(|text| text.len() <= MAX_TEXT)
}

/// Collects the inventory of the system under `root`.
///
/// # Errors
///
/// Returns an error if the package database cannot be read. A distribution
/// that is not supported is reported as a gap instead.
pub fn collect(root: &Root) -> Result<Inventory, InventoryError> {
    let read = |path: &str, limit| {
        root.read(path, limit).map_err(|source| InventoryError {
            path: path.to_owned(),
            source,
        })
    };
    let release = parse_os_release(&read("/etc/os-release", MIB)?);
    let mut inventory = Inventory {
        os: release.os(),
        ..Inventory::default()
    };
    let Some(ecosystem) = inventory.os.ecosystem.clone() else {
        inventory.gaps.push(CoverageGap::UnsupportedOs {
            name: inventory.os.name.clone(),
        });
        return Ok(inventory);
    };

    const STATUS: &str = "/var/lib/dpkg/status";
    let family = ecosystem.split(':').next().unwrap_or_default();
    let (packages, item, errors) = match family {
        "Debian" | "Ubuntu" => {
            let (mut packages, errors) = parse_status(&read(STATUS, 256 * MIB)?);
            apt::set_provenance(
                root,
                &release,
                &ecosystem,
                &mut packages,
                &mut inventory.gaps,
            );
            (packages, STATUS, errors)
        }
        "Alpine" => {
            const INSTALLED: &str = "/lib/apk/db/installed";
            let content = apk::read(root).map_err(|source| InventoryError {
                path: INSTALLED.to_owned(),
                source,
            })?;
            let (packages, errors) = parse_installed(&content, &ecosystem);
            (packages, INSTALLED, errors)
        }
        _ => {
            let vendors: &[&str] = match family {
                // The second one is on packages for Secure Boot, such as the
                // kernel.
                "Rocky Linux" => &["Rocky Enterprise Software Foundation", "Rocky"],
                "AlmaLinux" => &["AlmaLinux"],
                _ => &["Red Hat, Inc."],
            };
            let (headers, errors) =
                rpm::headers(root).map_err(|(path, detail)| InventoryError {
                    path,
                    source: io::Error::other(detail),
                })?;
            let packages = headers
                .into_iter()
                .map(|header| header.package(&ecosystem, vendors))
                .collect();
            (packages, "the RPM database", errors)
        }
    };
    let (packages, too_long): (Vec<_>, Vec<_>) = packages.into_iter().partition(is_plausible);
    let too_long = too_long
        .iter()
        .map(|package| format!("the entry of {} is too long", package.name));
    for detail in errors.into_iter().chain(too_long) {
        inventory.gaps.push(CoverageGap::ParseError {
            item: item.to_owned(),
            detail: detail.chars().take(MAX_DETAIL).collect(),
        });
    }
    if root.is_live() {
        inventory.running_kernel = kernel::running(root, &packages);
        inventory.listeners = Some(sockets::listeners(root, &packages));
        (inventory.outdated, inventory.hidden_processes) = old_files::find(root);
    }
    inventory.packages = packages;
    Ok(inventory)
}
