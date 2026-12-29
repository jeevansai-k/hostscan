//! OpenVEX documents: statements by a vendor or the user about whether a
//! vulnerability affects a product.

use hs_types::Finding;
use serde::Deserialize;

use crate::suppress::PolicyError;

#[derive(Deserialize)]
struct Document {
    author: String,
    timestamp: Option<String>,
    statements: Vec<RawStatement>,
}

#[derive(Deserialize)]
struct RawStatement {
    vulnerability: Vulnerability,
    timestamp: Option<String>,
    #[serde(default)]
    products: Vec<Product>,
    status: String,
    justification: Option<String>,
    impact_statement: Option<String>,
}

/// Older documents name the vulnerability with a plain string.
#[derive(Deserialize)]
#[serde(untagged)]
enum Vulnerability {
    Name(String),
    Object {
        name: String,
        #[serde(default)]
        aliases: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Product {
    Id(String),
    Object {
        #[serde(rename = "@id")]
        id: Option<String>,
        #[serde(default)]
        identifiers: Identifiers,
    },
}

#[derive(Default, Deserialize)]
struct Identifiers {
    purl: Option<String>,
}

/// One statement about one package.
#[derive(Debug)]
pub(crate) struct Statement {
    ids: Vec<String>,
    package: Purl,
    status: String,
    explanation: String,
    timestamp: String,
}

/// The parts of a [package URL](https://github.com/package-url/purl-spec) that
/// identify a Debian package.
#[derive(Debug, PartialEq, Eq)]
struct Purl {
    distro: String,
    name: String,
    version: Option<String>,
    /// Release name, from the `distro` qualifier.
    release: Option<String>,
}

pub(crate) fn parse(json: &str) -> Result<Vec<Statement>, PolicyError> {
    let document: Document =
        serde_json::from_str(json).map_err(|error| PolicyError(format!("not OpenVEX: {error}")))?;
    let mut statements = Vec::new();
    for raw in document.statements {
        if !["not_affected", "affected", "fixed", "under_investigation"]
            .contains(&raw.status.as_str())
        {
            return Err(PolicyError(format!("unknown status {:?}", raw.status)));
        }
        let ids = match raw.vulnerability {
            Vulnerability::Name(name) => vec![name],
            Vulnerability::Object { name, aliases } => [vec![name], aliases].concat(),
        };
        // The standard requires one of the two for "not affected".
        let explanation = raw.justification.or(raw.impact_statement);
        if raw.status == "not_affected" && explanation.is_none() {
            return Err(PolicyError(format!(
                "{ids:?}: \"not_affected\" needs a justification"
            )));
        }
        let timestamp = raw
            .timestamp
            .or_else(|| document.timestamp.clone())
            .unwrap_or_default();
        for product in raw.products {
            let purl = match product {
                Product::Id(id) => Some(id),
                Product::Object { id, identifiers } => identifiers.purl.or(id),
            };
            // Statements about other kinds of products do not concern us.
            let Some(package) = purl.as_deref().and_then(parse_purl) else {
                continue;
            };
            statements.push(Statement {
                ids: ids.clone(),
                package,
                status: raw.status.clone(),
                explanation: format!(
                    "{} says {}{}",
                    document.author,
                    raw.status.replace('_', " "),
                    explanation
                        .iter()
                        .map(|e| format!(": {}", e.replace('_', " ")))
                        .collect::<String>()
                ),
                timestamp: timestamp.clone(),
            });
        }
    }
    Ok(statements)
}

fn parse_purl(text: &str) -> Option<Purl> {
    let rest = text.strip_prefix("pkg:deb/")?;
    let rest = rest.split('#').next()?;
    let (path, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
    // Ubuntu writes releases with Pro support as `esm-infra/focal`.
    let release = match qualifiers
        .split('&')
        .find_map(|q| q.strip_prefix("distro="))
    {
        Some(value) => Some(decode(value)?.rsplit('/').next()?.to_owned()),
        None => None,
    };
    let (path, version) = match path.split_once('@') {
        Some((path, version)) => (path, Some(decode(version)?)),
        None => (path, None),
    };
    let (distro, name) = path.split_once('/')?;
    Some(Purl {
        distro: decode(distro)?.to_lowercase(),
        name: decode(name)?,
        version,
        release,
    })
}

/// Undoes percent-encoding. Versions contain `:` and `+`, which are often encoded.
fn decode(text: &str) -> Option<String> {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((first, tail)) = rest.split_first() {
        if *first == b'%' {
            let hex = std::str::from_utf8(tail.get(..2)?).ok()?;
            bytes.push(u8::from_str_radix(hex, 16).ok()?);
            rest = tail.get(2..)?;
        } else {
            bytes.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(bytes)
        .ok()
        .filter(|text| !text.is_empty())
}

/// The latest statement about a finding decides. Returns an explanation if it
/// says that there is no problem.
pub(crate) fn decide(
    statements: &[Statement],
    finding: &Finding,
    codename: &str,
) -> Option<String> {
    let latest = statements
        .iter()
        .filter(|statement| {
            let package = &statement.package;
            // Documents that name one build or release say nothing about others.
            statement.ids.contains(&finding.id)
                && ["debian", "ubuntu"].contains(&package.distro.as_str())
                && (package.name == finding.source_package
                    || finding.binaries.contains(&package.name))
                && package
                    .version
                    .as_ref()
                    .is_none_or(|version| *version == finding.version)
                && package
                    .release
                    .as_ref()
                    .is_none_or(|release| release == codename)
        })
        .max_by(|a, b| a.timestamp.cmp(&b.timestamp))?;
    ["not_affected", "fixed"]
        .contains(&latest.status.as_str())
        .then(|| format!("VEX: {}", latest.explanation))
}
