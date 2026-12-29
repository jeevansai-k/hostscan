//! Exceptions: findings that a user has reviewed and decided to hide.

use std::fmt;

use hs_types::{Finding, Scheme};
use hs_vercmp::compare;
use serde::Deserialize;

use crate::date::days_since_epoch;
use crate::vex::{self, Statement};

const SCHEMA: u32 = 1;

/// A policy file is wrong. The message names the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError(pub(crate) String);

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: u32,
    #[serde(default)]
    suppress: Vec<Suppression>,
}

/// One entry of a suppression file. Every field except `version` is required,
/// so that nobody has to guess later why something was hidden.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Suppression {
    id: String,
    package: String,
    version: Option<String>,
    justification: Justification,
    reason: String,
    author: String,
    expires: String,
}

/// OpenVEX justifications, and one for flaws that are real but accepted.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Justification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
    RiskAccepted,
}

impl Justification {
    fn text(self) -> &'static str {
        match self {
            Self::ComponentNotPresent => "component not present",
            Self::VulnerableCodeNotPresent => "vulnerable code not present",
            Self::VulnerableCodeNotInExecutePath => "vulnerable code is never executed",
            Self::VulnerableCodeCannotBeControlledByAdversary => "attackers cannot reach it",
            Self::InlineMitigationsAlreadyExist => "already mitigated",
            Self::RiskAccepted => "risk accepted",
        }
    }
}

/// All exceptions for one scan.
#[derive(Debug, Default)]
pub struct Exceptions {
    suppressions: Vec<(Suppression, u64)>,
    statements: Vec<Statement>,
}

impl Exceptions {
    /// Adds the entries of a suppression file.
    ///
    /// # Errors
    ///
    /// Returns an error if any entry is incomplete or has an invalid date. A
    /// typing mistake must not silently change what is hidden.
    pub fn add_suppressions(&mut self, toml: &str) -> Result<(), PolicyError> {
        let file: File = toml::from_str(toml).map_err(|error| PolicyError(error.to_string()))?;
        if file.schema != SCHEMA {
            return Err(PolicyError(format!(
                "schema {} is not supported, expected {SCHEMA}",
                file.schema
            )));
        }
        for entry in file.suppress {
            for (field, value) in [
                ("reason", &entry.reason),
                ("author", &entry.author),
                ("id", &entry.id),
                ("package", &entry.package),
            ] {
                if value.trim().is_empty() {
                    return Err(PolicyError(format!("{}: {field} is empty", entry.id)));
                }
            }
            let expires = days_since_epoch(&entry.expires).ok_or_else(|| {
                PolicyError(format!(
                    "{}: {:?} is not a date like 2027-01-31",
                    entry.id, entry.expires
                ))
            })?;
            self.suppressions.push((entry, expires));
        }
        Ok(())
    }

    /// Adds the statements of an [OpenVEX](https://openvex.dev) document.
    ///
    /// # Errors
    ///
    /// Returns an error if the document is not valid.
    pub fn add_vex(&mut self, json: &str) -> Result<(), PolicyError> {
        self.statements.extend(vex::parse(json)?);
        Ok(())
    }

    /// Marks each finding that an exception covers. `codename` is the release
    /// of the scanned system. Returns a message for each exception that has
    /// expired or has no effect.
    pub fn apply(&self, findings: &mut [Finding], codename: &str, today: u64) -> Vec<String> {
        let mut messages = Vec::new();
        for (entry, expires) in &self.suppressions {
            let mut covered: Vec<_> = findings.iter_mut().filter(|f| entry.covers(f)).collect();
            if today > *expires {
                if !covered.is_empty() {
                    messages.push(format!(
                        "The exception for {} in {} expired on {} and no longer applies",
                        entry.id, entry.package, entry.expires
                    ));
                }
                continue;
            }
            if covered.is_empty() {
                messages.push(format!(
                    "The exception for {} in {} matches nothing and can be removed",
                    entry.id, entry.package
                ));
            }
            for finding in &mut covered {
                finding.suppressed_by = Some(format!(
                    "{}: {} ({}, until {})",
                    entry.justification.text(),
                    entry.reason,
                    entry.author,
                    entry.expires
                ));
            }
        }
        for finding in findings.iter_mut().filter(|f| f.suppressed_by.is_none()) {
            finding.suppressed_by = vex::decide(&self.statements, finding, codename);
        }
        messages
    }
}

impl Suppression {
    fn covers(&self, finding: &Finding) -> bool {
        let same_version = |version: &String| {
            compare(Scheme::Deb, version, &finding.version).is_ok_and(std::cmp::Ordering::is_eq)
        };
        self.id == finding.id
            && self.package == finding.source_package
            && self.version.as_ref().is_none_or(same_version)
    }
}
