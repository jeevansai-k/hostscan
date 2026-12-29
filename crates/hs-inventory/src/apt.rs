//! Finds out which repository each package came from.
//!
//! This decides whether the distribution's advisories may be applied. A vendor
//! can ship its own build under the distribution's package name, with an
//! unrelated version. Pop!_OS does this with `linux`. The `Maintainer` field is
//! no help, because such builds often keep the original one.

use std::collections::{HashMap, HashSet};

use hs_fsroot::Root;
use hs_types::{Confidence, CoverageGap, Package, Provenance};

use crate::MIB;
use crate::deb822::paragraphs;
use crate::dpkg::source;
use crate::os_release::OsRelease;

const LISTS: &str = "/var/lib/apt/lists";

/// Who offers a package. `None` stands for the distribution itself.
type Offers<'a> = HashSet<Option<&'a str>>;

/// What the configured repositories offer, limited to installed names.
#[derive(Default)]
struct Index<'a> {
    versions: HashMap<(String, String), Offers<'a>>,
    names: HashMap<String, Offers<'a>>,
    sources: HashMap<String, Offers<'a>>,
}

/// Sets the provenance of every package.
pub(crate) fn set_provenance(
    root: &Root,
    release: &OsRelease,
    ecosystem: &str,
    packages: &mut [Package],
    gaps: &mut Vec<CoverageGap>,
) {
    let files = root.list(LISTS).unwrap_or_default();
    let origins = origins(root, &files, release);
    let mut lists: Vec<_> = files.iter().filter(|f| f.ends_with("_Packages")).collect();
    let compressed = files.iter().find(|f| f.contains("_Packages."));
    if let Some(file) = compressed {
        // An incomplete index would label distribution packages as foreign.
        lists.clear();
        gaps.push(CoverageGap::ParseError {
            item: format!("{LISTS}/{file}"),
            detail: "compressed package lists are not supported, so package origins are assumed"
                .to_owned(),
        });
    }

    let mut index = Index::default();
    {
        let names: HashSet<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        let sources: HashSet<&str> = packages.iter().map(|p| p.source_name.as_str()).collect();
        for file in &lists {
            let origin = origins
                .iter()
                .filter(|(stem, _)| file.starts_with(stem.as_str()))
                .max_by_key(|(stem, _)| stem.len())
                .map_or(Some(file.as_str()), |(_, origin)| origin.as_deref());
            match root.read(&format!("{LISTS}/{file}"), 512 * MIB) {
                Ok(content) => index.add(&content, origin, &names, &sources),
                Err(error) => gaps.push(CoverageGap::ParseError {
                    item: format!("{LISTS}/{file}"),
                    detail: error.to_string(),
                }),
            }
        }
    }

    for package in packages {
        let (provenance, confidence) = if lists.is_empty() {
            (Some(None), Confidence::Medium)
        } else {
            index.provenance(package)
        };
        package.provenance_confidence = confidence;
        package.provenance = match provenance {
            Some(None) => Provenance::Distro {
                ecosystem: ecosystem.to_owned(),
            },
            Some(Some(origin)) => Provenance::ThirdParty {
                origin: origin.to_owned(),
            },
            None => Provenance::Unknown,
        };
    }
}

/// Maps the common file name prefix of each repository to its origin.
fn origins(root: &Root, files: &[String], release: &OsRelease) -> Vec<(String, Option<String>)> {
    let (archive, codename) = release.archive();
    files
        .iter()
        .filter_map(|file| {
            let stem = file
                .strip_suffix("InRelease")
                .or_else(|| file.strip_suffix("Release"))?;
            let content = root.read(&format!("{LISTS}/{file}"), 16 * MIB).ok()?;
            let (mut origin, mut suite) = (None, None);
            paragraphs(&content, |fields| {
                origin = origin.or(fields.get("Origin"));
                suite = suite.or(fields.get("Codename"));
            });
            // Ubuntu Pro archives are called UbuntuESM and UbuntuESMApps.
            let official = origin.is_some_and(|origin| {
                origin == archive || (archive == "Ubuntu" && origin.starts_with("UbuntuESM"))
            });
            // A repository for another release has other versions and fixes.
            let same_release = suite
                .and_then(|suite| suite.strip_prefix(codename))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'));
            let label = match (official && !codename.is_empty(), same_release) {
                (true, true) => None,
                (true, false) => Some(format!("{archive} {}", suite.unwrap_or("unknown release"))),
                (false, _) => Some(origin.unwrap_or(stem.trim_end_matches('_')).to_owned()),
            };
            Some((stem.to_owned(), label))
        })
        .collect()
}

impl<'a> Index<'a> {
    fn add(
        &mut self,
        content: &[u8],
        origin: Option<&'a str>,
        names: &HashSet<&str>,
        sources: &HashSet<&str>,
    ) {
        paragraphs(content, |fields| {
            let (Some(name), Some(version)) = (fields.get("Package"), fields.get("Version")) else {
                return;
            };
            let source = source(fields).map_or(name, |(source, _)| source);
            if sources.contains(source) {
                offer(&mut self.sources, source, origin);
            }
            if names.contains(name) {
                offer(&mut self.names, name, origin);
                let key = (name.to_owned(), version.to_owned());
                self.versions.entry(key).or_default().insert(origin);
            }
        });
    }

    /// Outer `None` means the evidence does not decide. Inner `None` means the
    /// distribution.
    fn provenance(&self, package: &Package) -> (Option<Option<&'a str>>, Confidence) {
        let key = (package.name.clone(), package.version.clone());
        if let Some(offers) = self.versions.get(&key) {
            let origin = if offers.contains(&None) {
                None
            } else {
                first(offers)
            };
            return (Some(origin), Confidence::High);
        }
        // Archives drop old versions, so an outdated package is often not
        // listed. It is still clear if only one side offers that name. Old
        // kernels need the source name, since each has its own package name.
        let offers = self
            .names
            .get(&package.name)
            .or_else(|| self.sources.get(&package.source_name));
        match offers {
            Some(offers) if !offers.contains(&None) => (Some(first(offers)), Confidence::Medium),
            Some(offers) if offers.len() == 1 => (Some(None), Confidence::Medium),
            _ => (None, Confidence::Low),
        }
    }
}

fn offer<'a>(map: &mut HashMap<String, Offers<'a>>, name: &str, origin: Option<&'a str>) {
    if let Some(offers) = map.get_mut(name) {
        offers.insert(origin);
    } else {
        map.insert(name.to_owned(), HashSet::from([origin]));
    }
}

/// The alphabetically first origin, so that results do not vary between runs.
fn first<'a>(offers: &Offers<'a>) -> Option<&'a str> {
    offers.iter().copied().min().flatten()
}
