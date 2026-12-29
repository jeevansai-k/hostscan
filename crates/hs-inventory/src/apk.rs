//! Alpine's list of installed packages: one paragraph for each package, with a
//! letter in front of each line.

use std::collections::HashMap;
use std::io;

use hs_fsroot::Root;
use hs_types::{Confidence, Package, Provenance, Scheme};

use crate::MIB;
use crate::owners::canonical;

/// The second path is used if /lib is merged into /usr.
const PATHS: [&str; 2] = ["/lib/apk/db/installed", "/usr/lib/apk/db/installed"];

pub(crate) fn read(root: &Root) -> io::Result<Vec<u8>> {
    root.read(PATHS[0], 256 * MIB)
        .or_else(|_| root.read(PATHS[1], 256 * MIB))
}

/// Reads the installed packages. The second value describes each entry that
/// could not be used.
///
/// The list does not say which repository a package came from. Alpine signs
/// packages with the key of its builders, but does not record that either.
#[must_use]
pub fn parse_installed(input: &[u8], ecosystem: &str) -> (Vec<Package>, Vec<String>) {
    let (mut packages, mut errors) = (Vec::new(), Vec::new());
    for entry in paragraphs(input) {
        let get = |key: u8| {
            let line = entry.iter().find(|line| line.starts_with(&[key, b':']))?;
            std::str::from_utf8(line.get(2..)?)
                .ok()
                .map(str::trim)
                .filter(|v| !v.is_empty())
        };
        let (Some(name), Some(version)) = (get(b'P'), get(b'V')) else {
            errors.push(format!(
                "{} has no version",
                get(b'P').unwrap_or("an entry without a name")
            ));
            continue;
        };
        // Packages that users build themselves do not name a repository, but
        // Alpine's always do.
        let from_alpine = get(b'U').is_some_and(|url| url.contains("alpinelinux.org"))
            || get(b'm').is_some_and(|maintainer| maintainer.contains("alpinelinux.org"))
            || get(b'c').is_some();
        packages.push(Package {
            scheme: Scheme::Apk,
            name: name.to_owned(),
            version: version.to_owned(),
            arch: get(b'A').unwrap_or_default().to_owned(),
            source_name: get(b'o').unwrap_or(name).to_owned(),
            source_version: version.to_owned(),
            module_stream: None,
            provenance: if from_alpine {
                Provenance::Distro {
                    ecosystem: ecosystem.to_owned(),
                }
            } else {
                Provenance::Unknown
            },
            provenance_confidence: Confidence::Medium,
        });
    }
    (packages, errors)
}

fn paragraphs(input: &[u8]) -> impl Iterator<Item = Vec<&[u8]>> {
    let mut lines = input.split(|c| *c == b'\n').peekable();
    std::iter::from_fn(move || {
        while lines.next_if(|line| line.is_empty()).is_some() {}
        lines.peek()?;
        let mut entry = Vec::new();
        while let Some(line) = lines.next_if(|line| !line.is_empty()) {
            entry.push(line);
        }
        Some(entry)
    })
}

/// Finds the owners of `wanted`, whose keys are canonical paths.
pub(crate) fn owners(
    root: &Root,
    wanted: &HashMap<String, Vec<&String>>,
) -> HashMap<String, usize> {
    let content = read(root).unwrap_or_default();
    let mut owners = HashMap::new();
    let mut package = 0;
    for entry in paragraphs(&content) {
        // Count only what `parse_installed` accepted, so that indexes agree.
        let has = |key: u8| {
            entry
                .iter()
                .any(|line| line.len() > 2 && line.starts_with(&[key, b':']))
        };
        if !has(b'P') || !has(b'V') {
            continue;
        }
        let mut directory = String::new();
        for line in &entry {
            match line {
                [b'F', b':', path @ ..] => {
                    directory = String::from_utf8_lossy(path).into_owned();
                }
                [b'R', b':', name @ ..] => {
                    let path = format!("/{directory}/{}", String::from_utf8_lossy(name));
                    let path = path.replace("//", "/");
                    for path in wanted.get(&canonical(&path)).into_iter().flatten() {
                        owners.entry((*path).clone()).or_insert(package);
                    }
                }
                _ => {}
            }
        }
        package += 1;
    }
    owners
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALLED: &str = "\
C:Q1abc
P:libcrypto3
V:3.1.4-r2
A:x86_64
U:https://www.openssl.org/
o:openssl
m:Someone <x@example.org>
c:7749273f
F:lib
R:libcrypto.so.3
F:etc/ssl
R:openssl.cnf

P:broken

P:local-tool
V:1.0-r0
A:x86_64
";

    #[test]
    fn reads_packages_and_their_origin() {
        let (packages, errors) = parse_installed(INSTALLED.as_bytes(), "Alpine:v3.19");
        assert_eq!(errors, ["broken has no version"]);
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0].source_name, "openssl");
        assert_eq!(
            packages[0].provenance,
            Provenance::Distro {
                ecosystem: "Alpine:v3.19".to_owned()
            }
        );
        assert_eq!(packages[1].source_name, "local-tool");
        assert_eq!(packages[1].provenance, Provenance::Unknown);
        assert!(parse_installed(b"\n\n\xff\nX\n:\n", "").0.is_empty());
    }
}
