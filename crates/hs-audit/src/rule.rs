//! The rule format.

use std::collections::HashSet;
use std::fmt;

use hs_types::Rating;
use serde::Deserialize;

use crate::Outcome;

/// Changes when older versions would misread the format.
const SCHEMA: u32 = 1;

/// A rule file is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleError(String);

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    schema: u32,
    #[serde(default)]
    rule: Vec<Rule>,
}

/// One rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Identifier. Never reused for something else.
    pub id: String,
    /// Raised whenever the meaning of the rule changes.
    pub revision: u32,
    /// What should be true.
    pub title: String,
    /// How bad a failure is.
    #[serde(deserialize_with = "rating")]
    pub severity: Rating,
    /// Distributions it applies to, or `*`.
    pub platforms: Vec<String>,
    /// Why it matters.
    pub rationale: String,
    /// How to fix it.
    pub remediation: String,
    pub(crate) probe: Probe,
    pub(crate) expect: Expect,
}

/// Where to look.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Probe {
    /// A kernel setting, live and in the files applied at boot.
    Sysctl { key: String },
    /// An option of the SSH server, and its value if the file does not set it.
    SshdOption { key: String, default: String },
    /// Permissions of a file.
    FileMode { path: String, owner: u32 },
    /// Options of a mounted file system.
    MountOption { path: String },
    /// A parameter given to the kernel at boot.
    KernelCmdline { key: String },
    /// Ports that accept connections from other machines.
    ListeningSocket { ports: Vec<u16> },
    /// Set-user-ID files that no package installed.
    SuidUnowned { exclude_paths: Vec<String> },
    /// Users who can run everything as root without a password.
    SudoNopasswdAll {},
}

/// What to find there.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Expect {
    OneOf {
        values: Vec<String>,
    },
    NoneOf {
        values: Vec<String>,
    },
    AtLeast {
        value: i64,
    },
    AtMost {
        value: i64,
    },
    /// All of these are present.
    Contains {
        values: Vec<String>,
    },
    /// No permission bit beyond these is set.
    ModeWithin {
        mode: String,
    },
    /// Nothing was found.
    Empty {},
}

fn rating<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Rating, D::Error> {
    match String::deserialize(deserializer)?.as_str() {
        "low" => Ok(Rating::Low),
        "medium" => Ok(Rating::Medium),
        "high" => Ok(Rating::High),
        "critical" => Ok(Rating::Critical),
        other => Err(serde::de::Error::custom(format!(
            "unknown severity {other:?}"
        ))),
    }
}

/// Parses a rule file.
///
/// # Errors
///
/// Returns an error if the file has unknown fields, duplicate rules, or a rule
/// whose probe and expectation do not fit together.
pub fn parse_rules(toml: &str) -> Result<Vec<Rule>, RuleError> {
    let file: RuleFile = toml::from_str(toml).map_err(|error| RuleError(error.to_string()))?;
    if file.schema != SCHEMA {
        return Err(RuleError(format!(
            "schema {} is not supported, expected {SCHEMA}",
            file.schema
        )));
    }
    let mut ids = HashSet::new();
    for rule in &file.rule {
        if !ids.insert(&rule.id) {
            return Err(RuleError(format!("{} is defined twice", rule.id)));
        }
        if !rule.fits() {
            return Err(RuleError(format!(
                "{}: this probe cannot be compared that way",
                rule.id
            )));
        }
    }
    Ok(file.rule)
}

/// The rules that come with the program.
///
/// # Errors
///
/// Returns an error if they are invalid, which a test rules out.
pub fn built_in_rules() -> Result<Vec<Rule>, RuleError> {
    parse_rules(include_str!("../rules.toml"))
}

impl Rule {
    /// Catches mistakes that would otherwise make a rule always pass or fail.
    fn fits(&self) -> bool {
        match &self.probe {
            Probe::Sysctl { key } => {
                let valid = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-');
                key.bytes().all(valid) && !key.contains("..") && self.expect.is_scalar()
            }
            Probe::SshdOption { .. } | Probe::KernelCmdline { .. } => self.expect.is_scalar(),
            Probe::FileMode { .. } => {
                matches!(&self.expect, Expect::ModeWithin { mode } if parse_mode(mode).is_some())
            }
            Probe::MountOption { .. } => matches!(self.expect, Expect::Contains { .. }),
            Probe::ListeningSocket { .. }
            | Probe::SuidUnowned { .. }
            | Probe::SudoNopasswdAll {} => matches!(self.expect, Expect::Empty {}),
        }
    }
}

pub(crate) fn parse_mode(text: &str) -> Option<u32> {
    u32::from_str_radix(text, 8)
        .ok()
        .filter(|mode| *mode <= 0o7777)
}

impl Expect {
    fn is_scalar(&self) -> bool {
        matches!(
            self,
            Self::OneOf { .. } | Self::NoneOf { .. } | Self::AtLeast { .. } | Self::AtMost { .. }
        )
    }

    /// Whether a single value is as expected. `None` if it cannot be compared.
    pub(crate) fn accepts(&self, value: &str) -> Option<bool> {
        let among = |values: &[String]| values.iter().any(|v| v.eq_ignore_ascii_case(value));
        match self {
            Self::OneOf { values } => Some(among(values)),
            Self::NoneOf { values } => Some(!among(values)),
            Self::AtLeast { value: limit } => Some(value.parse::<i64>().ok()? >= *limit),
            Self::AtMost { value: limit } => Some(value.parse::<i64>().ok()? <= *limit),
            Self::Contains { .. } | Self::ModeWithin { .. } | Self::Empty {} => None,
        }
    }
}

/// Turns the answer to "is it as expected?" into an outcome.
pub(crate) fn outcome(accepted: Option<bool>, evidence: String) -> Outcome {
    match accepted {
        Some(true) => Outcome::Pass(evidence),
        Some(false) => Outcome::Fail(evidence),
        None => Outcome::NotAssessed(format!("unexpected value: {evidence}")),
    }
}
