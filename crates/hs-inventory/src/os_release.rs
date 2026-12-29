//! `/etc/os-release` and the choice of advisory ecosystem.

use std::collections::HashMap;

use hs_types::Os;

/// Ubuntu derivatives that use Ubuntu's archive and name the Ubuntu release
/// they are based on. `ID_LIKE` is not enough: it can list both Ubuntu and
/// Debian, and does not say which release.
const UBUNTU_DERIVATIVES: [&str; 5] = ["elementary", "linuxmint", "neon", "pop", "zorin"];

/// Long-term releases that derivatives build on.
const UBUNTU_LTS: [(&str, &str); 6] = [
    ("xenial", "16.04"),
    ("bionic", "18.04"),
    ("focal", "20.04"),
    ("jammy", "22.04"),
    ("noble", "24.04"),
    ("resolute", "26.04"),
];

/// The fields of `os-release` that identify a distribution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    id: String,
    version_id: String,
    pretty_name: String,
    codename: String,
    ubuntu_codename: String,
}

/// Parses `os-release`, which uses shell variable syntax.
#[must_use]
pub fn parse_os_release(input: &[u8]) -> OsRelease {
    let text = String::from_utf8_lossy(input);
    let mut fields: HashMap<&str, String> = text
        .lines()
        .filter_map(|line| line.trim().split_once('='))
        .filter(|(key, _)| !key.starts_with('#'))
        .map(|(key, value)| (key, unquote(value)))
        .collect();
    let mut take = |key| fields.remove(key).unwrap_or_default();
    OsRelease {
        id: take("ID"),
        version_id: take("VERSION_ID"),
        pretty_name: take("PRETTY_NAME"),
        codename: take("VERSION_CODENAME"),
        ubuntu_codename: take("UBUNTU_CODENAME"),
    }
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    let inner = ['"', '\'']
        .iter()
        .find_map(|quote| value.strip_prefix(*quote)?.strip_suffix(*quote));
    inner.unwrap_or(value).replace('\\', "")
}

impl OsRelease {
    /// The distribution and the ecosystem whose advisories apply to it.
    #[must_use]
    pub fn os(&self) -> Os {
        let name = [&self.pretty_name, &self.id]
            .into_iter()
            .find(|n| !n.is_empty());
        Os {
            name: name.map_or("unknown", String::as_str).to_owned(),
            ecosystem: self.ecosystem(),
            codename: self.archive().1.to_owned(),
            minor_ecosystem: (self.id == "rhel" && self.version_id.contains('.'))
                .then(|| format!("Red Hat:{}", self.version_id)),
        }
    }

    fn ecosystem(&self) -> Option<String> {
        match self.id.as_str() {
            // Testing and unstable have no version number.
            "debian" if is_number(&self.version_id) => Some(format!("Debian:{}", self.version_id)),
            "ubuntu" => ubuntu(&self.version_id),
            "rhel" => enterprise("Red Hat", &self.version_id),
            "rocky" => enterprise("Rocky Linux", &self.version_id),
            "almalinux" => enterprise("AlmaLinux", &self.version_id),
            "alpine" => alpine(&self.version_id),
            id if UBUNTU_DERIVATIVES.contains(&id) => {
                let (_, version) = UBUNTU_LTS
                    .iter()
                    .find(|(name, _)| *name == self.ubuntu_codename)?;
                ubuntu(version)
            }
            _ => None,
        }
    }

    /// `Origin` of the official archive for `ecosystem`, and the release name.
    pub(crate) fn archive(&self) -> (&'static str, &str) {
        if self.id == "debian" {
            ("Debian", &self.codename)
        } else if self.id == "ubuntu" {
            ("Ubuntu", &self.codename)
        } else {
            ("Ubuntu", &self.ubuntu_codename)
        }
    }
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit())
}

/// RHEL and its rebuilds share advisories across minor releases. Version 8
/// uses another package database, which the scanner cannot read.
fn enterprise(name: &str, version: &str) -> Option<String> {
    let major = version.split('.').next()?;
    ["9", "10"]
        .contains(&major)
        .then(|| format!("{name}:{major}"))
}

/// Advisories exist for stable branches such as `3.19`. Development versions
/// have a suffix.
fn alpine(version: &str) -> Option<String> {
    let mut parts = version.split('.');
    let (major, minor, patch) = (parts.next()?, parts.next()?, parts.next().unwrap_or("0"));
    let valid = [major, minor, patch].into_iter().all(is_number) && parts.next().is_none();
    valid.then(|| format!("Alpine:v{major}.{minor}"))
}

/// Releases from April of even years have long-term support.
fn ubuntu(version: &str) -> Option<String> {
    let (year, month) = version.split_once('.')?;
    if !is_number(year) || !is_number(month) {
        return None;
    }
    let lts = month == "04" && year.parse::<u32>().ok()? % 2 == 0;
    Some(format!("Ubuntu:{version}{}", if lts { ":LTS" } else { "" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ecosystem(text: &str) -> Option<String> {
        parse_os_release(text.as_bytes()).os().ecosystem
    }

    #[test]
    fn maps_supported_distributions() {
        let cases = [
            ("ID=debian\nVERSION_ID=\"12\"", Some("Debian:12")),
            (
                "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux trixie/sid\"",
                None,
            ),
            ("ID=ubuntu\nVERSION_ID=\"24.04\"", Some("Ubuntu:24.04:LTS")),
            ("ID=ubuntu\nVERSION_ID='25.10'", Some("Ubuntu:25.10")),
            ("ID=ubuntu\nVERSION_ID=25.04", Some("Ubuntu:25.04")),
            ("ID=ubuntu\nVERSION_ID=\"24.04:Pro\"", None),
            (
                "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"24.04\"\nUBUNTU_CODENAME=noble",
                Some("Ubuntu:24.04:LTS"),
            ),
            ("ID=pop\nVERSION_ID=24.04", None),
            ("ID=other\nID_LIKE=ubuntu\nUBUNTU_CODENAME=noble", None),
            ("ID=\"rocky\"\nVERSION_ID=\"9.3\"", Some("Rocky Linux:9")),
            (
                "ID=\"almalinux\"\nVERSION_ID=\"10.1\"",
                Some("AlmaLinux:10"),
            ),
            ("ID=\"rhel\"\nVERSION_ID=\"9.4\"", Some("Red Hat:9")),
            ("ID=\"rhel\"\nVERSION_ID=\"8.10\"", None),
            ("ID=alpine\nVERSION_ID=3.19.0", Some("Alpine:v3.19")),
            ("ID=alpine\nVERSION_ID=3.24.0_alpha20260101", None),
            ("", None),
        ];
        for (text, expected) in cases {
            assert_eq!(ecosystem(text).as_deref(), expected, "{text}");
        }
    }

    #[test]
    fn reads_the_display_name() {
        let os = parse_os_release(b"# comment\nPRETTY_NAME=\"Pop!_OS 24.04 LTS\"\nID=pop\n").os();
        assert_eq!(os.name, "Pop!_OS 24.04 LTS");
        assert_eq!(parse_os_release(b"\xff\n=\n==").os().name, "unknown");
    }
}
