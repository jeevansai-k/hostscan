//! The dpkg status file.

use hs_types::{Confidence, Package, Provenance, Scheme};

use crate::deb822::{Fields, paragraphs};

/// Reads the installed packages from a dpkg status file. The second value
/// describes each entry that could not be used.
///
/// The provenance of every package is left unknown.
#[must_use]
pub fn parse_status(input: &[u8]) -> (Vec<Package>, Vec<String>) {
    let (mut packages, mut errors) = (Vec::new(), Vec::new());
    paragraphs(input, |fields| match package(fields) {
        Ok(Some(package)) => packages.push(package),
        Ok(None) => {}
        Err(error) => errors.push(error),
    });
    (packages, errors)
}

fn package(fields: &Fields<'_>) -> Result<Option<Package>, String> {
    let name = fields
        .get("Package")
        .ok_or("entry without a package name")?;
    // "want flag state". Removed packages stay listed while config files remain.
    let state = fields
        .get("Status")
        .and_then(|status| status.split_ascii_whitespace().nth(2));
    match state {
        Some("not-installed" | "config-files") => return Ok(None),
        Some(_) => {}
        None => return Err(format!("{name} has no status")),
    }
    let version = fields
        .get("Version")
        .ok_or_else(|| format!("{name} has no version"))?;
    let (source_name, source_version) = source(fields).unwrap_or((name, None));
    Ok(Some(Package {
        scheme: Scheme::Deb,
        name: name.to_owned(),
        version: version.to_owned(),
        arch: fields.get("Architecture").unwrap_or_default().to_owned(),
        source_name: source_name.to_owned(),
        source_version: source_version.unwrap_or(version).to_owned(),
        module_stream: None,
        provenance: Provenance::Unknown,
        provenance_confidence: Confidence::Low,
    }))
}

/// The `Source` field: a name, with the version in parentheses if it differs
/// from the binary version. A missing field means the names are the same.
pub(crate) fn source<'a>(fields: &Fields<'a>) -> Option<(&'a str, Option<&'a str>)> {
    let field = fields.get("Source")?;
    // Field values are trimmed by ASCII rules. Splitting at other kinds of space
    // could leave an empty name, which would match no advisory.
    let (name, rest) = field
        .split_once(|c: char| c.is_ascii_whitespace())
        .unwrap_or((field, ""));
    let version = rest
        .trim()
        .strip_prefix('(')
        .and_then(|v| v.strip_suffix(')'));
    Some((name, version.map(str::trim).filter(|v| !v.is_empty())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "\
Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.11-1~deb12u1
Description: Secure Sockets Layer toolkit
 Package: not-a-field
 .
 Status: deinstall ok config-files

Package: removed
Status: deinstall ok config-files
Version: 1

package: rebuilt
Status: hold ok unpacked
Source: original (2.0-1)
Version: 2.0-1+b1

Package: broken
Status: install ok installed

Version: 5
Status: install ok installed
";

    #[test]
    fn reads_installed_packages_and_their_source() {
        let (packages, errors) = parse_status(STATUS.as_bytes());
        let summary: Vec<_> = packages
            .iter()
            .map(|p| [&p.name, &p.version, &p.source_name, &p.source_version].map(String::as_str))
            .collect();
        assert_eq!(
            summary,
            [
                ["libssl3", "3.0.11-1~deb12u1", "openssl", "3.0.11-1~deb12u1"],
                ["rebuilt", "2.0-1+b1", "original", "2.0-1"],
            ]
        );
        assert_eq!(
            errors,
            ["broken has no version", "entry without a package name"]
        );
    }

    /// Found by fuzzing.
    #[test]
    fn the_source_name_is_never_empty() {
        for space in ["\u{b}", "\u{85}", "\u{a0}", "\u{2003}"] {
            let status =
                format!("Package: p\nStatus: install ok installed\nVersion: 1\nSource: {space}x\n");
            let (packages, _) = parse_status(status.as_bytes());
            assert_eq!(packages[0].source_name, format!("{space}x"));
        }
    }

    #[test]
    fn survives_garbage() {
        for input in [
            &b""[..],
            b"\n\n\n",
            b":",
            b"\xff\xfe: \xff",
            b"Package",
            b" \tPackage: x",
            b"Package:\r\n",
        ] {
            assert!(parse_status(input).0.is_empty());
        }
    }
}
