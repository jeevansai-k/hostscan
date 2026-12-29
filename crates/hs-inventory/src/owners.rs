//! Finds the package that installed a file.

use std::collections::{HashMap, HashSet};

use hs_fsroot::Root;
use hs_types::{Package, Scheme};

use crate::{MIB, apk, rpm};

/// Directories that merged-/usr systems replace with links. Package lists may
/// use either name.
const MERGED: [&str; 7] = [
    "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/libo32/",
];

/// One name for paths that are the same after the /usr merge.
#[must_use]
pub fn canonical(path: &str) -> String {
    if MERGED.iter().any(|prefix| path.starts_with(prefix)) {
        format!("/usr{path}")
    } else {
        path.to_owned()
    }
}

/// Maps each of `paths` that belongs to a package to that package, as an index
/// into `packages`. The keys are the paths as given.
#[must_use]
pub fn find_owners(
    root: &Root,
    packages: &[Package],
    paths: &HashSet<String>,
) -> HashMap<String, usize> {
    if paths.is_empty() {
        return HashMap::new();
    }
    let scheme = packages
        .first()
        .map_or(Scheme::Deb, |package| package.scheme);
    // A diverted file is listed under its original name.
    let diverted = if scheme == Scheme::Deb {
        diversions(root)
    } else {
        HashMap::new()
    };
    let mut wanted: HashMap<String, Vec<&String>> = HashMap::new();
    for path in paths {
        let name = canonical(path);
        let original = diverted.get(&name).cloned().unwrap_or(name);
        wanted.entry(original).or_default().push(path);
    }

    match scheme {
        Scheme::Deb => {}
        Scheme::Rpm => return rpm::owners(root, packages, &wanted),
        Scheme::Apk => return apk::owners(root, &wanted),
    }

    let mut owners = HashMap::new();
    for (index, package) in packages.iter().enumerate() {
        let Some(list) = file_list(root, package) else {
            continue;
        };
        for line in list.split(|c| *c == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else {
                continue;
            };
            for path in wanted.get(&canonical(line)).into_iter().flatten() {
                owners.entry((*path).clone()).or_insert(index);
            }
        }
    }
    owners
}

/// The files a package installed. Packages that can be installed for several
/// architectures at once have the architecture in the file name.
pub(crate) fn file_list(root: &Root, package: &Package) -> Option<Vec<u8>> {
    [
        package.name.clone(),
        format!("{}:{}", package.name, package.arch),
    ]
    .iter()
    .find_map(|name| {
        root.read(&format!("/var/lib/dpkg/info/{name}.list"), 64 * MIB)
            .ok()
    })
}

/// Maps the new name of each diverted file to its original name.
fn diversions(root: &Root) -> HashMap<String, String> {
    let content = root
        .read("/var/lib/dpkg/diversions", 16 * MIB)
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&content);
    let lines: Vec<_> = text.lines().collect();
    // Three lines each: original name, new name, package that diverts it.
    lines
        .as_chunks::<3>()
        .0
        .iter()
        .map(|[from, to, _]| (canonical(to), canonical(from)))
        .collect()
}
