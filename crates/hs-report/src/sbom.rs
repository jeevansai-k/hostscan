//! The installed packages as a CycloneDX document.

use std::fmt::Write as _;
use std::io::{self, Write};

use hs_types::{Inventory, Package, Provenance, Scheme};
use serde_json::{Value, json};

/// Writes the installed packages as CycloneDX 1.6 in JSON.
///
/// `timestamp` is the current time as in RFC 3339.
///
/// # Errors
///
/// Returns an error if `out` cannot be written.
pub fn render(inventory: &Inventory, timestamp: &str, out: &mut dyn Write) -> io::Result<()> {
    let components: Vec<Value> = inventory
        .packages
        .iter()
        .enumerate()
        .map(|(index, package)| {
            let mut properties = vec![
                json!({"name": "hostscan:source", "value": package.source_name}),
                json!({"name": "hostscan:sourceVersion", "value": package.source_version}),
            ];
            if let Some(stream) = &package.module_stream {
                properties.push(json!({"name": "hostscan:moduleStream", "value": stream}));
            }
            if let Provenance::ThirdParty { origin } = &package.provenance {
                properties.push(json!({"name": "hostscan:origin", "value": origin}));
            }
            json!({
                "type": "library",
                // The same package can be installed more than once.
                "bom-ref": format!("package-{index}"),
                "name": package.name,
                "version": package.version,
                "purl": purl(package),
                "properties": properties,
            })
        })
        .collect();
    let document = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{
                "type": "application",
                "name": "hostscan",
                "version": env!("CARGO_PKG_VERSION"),
            }]},
            "component": {
                "type": "operating-system",
                "bom-ref": "system",
                "name": inventory.os.name,
            },
        },
        "components": components,
    });
    crate::write_json(&document, out)
}

/// A package URL, which other tools use to recognise a package.
fn purl(package: &Package) -> String {
    let kind = match package.scheme {
        Scheme::Deb => "deb",
        Scheme::Rpm => "rpm",
        Scheme::Apk => "apk",
    };
    // `Ubuntu:24.04:LTS` or `Alpine:v3.19`
    let distro = match &package.provenance {
        Provenance::Distro { ecosystem } => {
            let mut parts = ecosystem.split(':');
            parts.next().zip(parts.next()).and_then(|(name, version)| {
                let name = match name {
                    "Debian" => "debian",
                    "Ubuntu" => "ubuntu",
                    "Red Hat" => "redhat",
                    "Rocky Linux" => "rocky",
                    "AlmaLinux" => "almalinux",
                    "Alpine" => "alpine",
                    _ => return None,
                };
                Some((name, version.trim_start_matches('v')))
            })
        }
        _ => None,
    };
    // For RPM the epoch is not part of the version.
    let (epoch, version) = match package.version.split_once(':') {
        Some((epoch, version)) if package.scheme == Scheme::Rpm => (epoch, version),
        _ => ("0", package.version.as_str()),
    };
    let mut purl = format!("pkg:{kind}/");
    if let Some((name, _)) = distro {
        let _ = write!(purl, "{name}/");
    }
    let _ = write!(
        purl,
        "{}@{}?arch={}",
        escape(&package.name),
        escape(version),
        escape(&package.arch)
    );
    if let Some((name, version)) = distro {
        let _ = write!(purl, "&distro={name}-{version}");
    }
    if epoch != "0" {
        let _ = write!(purl, "&epoch={}", escape(epoch));
    }
    purl
}

fn escape(text: &str) -> String {
    let mut escaped = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b".-_~:".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use hs_types::Confidence;

    use super::*;

    fn package(scheme: Scheme, name: &str, version: &str, ecosystem: &str) -> Package {
        Package {
            scheme,
            name: name.to_owned(),
            version: version.to_owned(),
            arch: "x86_64".to_owned(),
            source_name: name.to_owned(),
            source_version: version.to_owned(),
            module_stream: None,
            provenance: if ecosystem.is_empty() {
                Provenance::Unknown
            } else {
                Provenance::Distro {
                    ecosystem: ecosystem.to_owned(),
                }
            },
            provenance_confidence: Confidence::High,
        }
    }

    #[test]
    fn package_urls() {
        for (package, expected) in [
            (
                package(Scheme::Deb, "g++", "1:9.2p1-2+b1", "Debian:12"),
                "pkg:deb/debian/g%2B%2B@1:9.2p1-2%2Bb1?arch=x86_64&distro=debian-12",
            ),
            (
                package(Scheme::Rpm, "openssl", "1:3.0.7-24.el9", "Rocky Linux:9"),
                "pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64&distro=rocky-9&epoch=1",
            ),
            (
                package(Scheme::Rpm, "bash", "0:5.1.8-9.el9", "Red Hat:9"),
                "pkg:rpm/redhat/bash@5.1.8-9.el9?arch=x86_64&distro=redhat-9",
            ),
            (
                package(Scheme::Apk, "musl", "1.2.4_git1-r4", "Alpine:v3.19"),
                "pkg:apk/alpine/musl@1.2.4_git1-r4?arch=x86_64&distro=alpine-3.19",
            ),
            (
                package(Scheme::Deb, "x", "1", ""),
                "pkg:deb/x@1?arch=x86_64",
            ),
        ] {
            assert_eq!(purl(&package), expected);
        }
    }

    #[test]
    fn a_document() {
        let mut inventory = Inventory::default();
        inventory
            .packages
            .push(package(Scheme::Deb, "a\"b", "1", "Ubuntu:24.04:LTS"));
        let mut out = Vec::new();
        render(&inventory, "2026-01-01T00:00:00Z", &mut out).unwrap();
        let document: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(document["components"][0]["name"], "a\"b");
        let purl = "pkg:deb/ubuntu/a%22b@1?arch=x86_64&distro=ubuntu-24.04";
        assert_eq!(document["components"][0]["purl"], purl);
    }
}
