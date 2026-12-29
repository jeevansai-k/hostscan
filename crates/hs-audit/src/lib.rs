//! Checks the configuration of a host against declarative rules.
//!
//! A rule names a probe from a fixed list and the value it should find. Rules
//! cannot run commands, so a rule file can do no harm beyond a wrong result.

mod probe;
mod rule;

use std::io::ErrorKind;

use hs_fsroot::Root;
use hs_types::{Inventory, Rating};
use serde::Serialize;

pub use probe::suid::{SUID_TASK, suid_task};
pub use rule::{Rule, RuleError, built_in_rules, parse_rules};

/// What a rule found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", content = "detail", rename_all = "snake_case")]
pub enum Outcome {
    /// The setting is as expected. Holds what was found.
    Pass(String),
    /// The setting is not as expected. Holds what was found.
    Fail(String),
    /// The rule makes no sense on this system.
    NotApplicable(String),
    /// The setting could not be determined. This is not a pass.
    NotAssessed(String),
}

/// The result of one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    /// Rule identifier.
    pub id: String,
    /// Raised whenever the meaning of the rule changes.
    pub revision: u32,
    /// What should be true.
    pub title: String,
    /// How bad a failure is.
    pub severity: Rating,
    /// What was found.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// Why it matters.
    pub rationale: String,
    /// How to fix it.
    pub remediation: String,
}

/// The system to check.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// Its files.
    pub root: &'a Root,
    /// Its packages and sockets.
    pub inventory: &'a Inventory,
    /// Whether it is running. If not, settings of the kernel and network
    /// belong to another system and are not checked.
    pub live: bool,
}

/// Checks every rule.
#[must_use]
pub fn evaluate(rules: &[Rule], target: &Target<'_>) -> Vec<CheckResult> {
    rules
        .iter()
        .map(|rule| CheckResult {
            id: rule.id.clone(),
            revision: rule.revision,
            title: rule.title.clone(),
            severity: rule.severity,
            outcome: check(rule, target),
            rationale: rule.rationale.clone(),
            remediation: rule.remediation.clone(),
        })
        .collect()
}

fn check(rule: &Rule, target: &Target<'_>) -> Outcome {
    let ecosystem = target.inventory.os.ecosystem.as_deref().unwrap_or_default();
    let platform = ecosystem
        .split(':')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    if !rule.platforms.iter().any(|p| p == "*" || *p == platform) {
        return Outcome::NotApplicable(format!("not meant for {}", target.inventory.os.name));
    }
    rule.probe
        .check(&rule.expect, target)
        .unwrap_or_else(|reason| reason.into())
}

/// Why a probe has no value to compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoValue {
    /// Not relevant on this system.
    NotApplicable(String),
    /// Relevant, but could not be determined.
    Unknown(String),
}

impl From<NoValue> for Outcome {
    fn from(reason: NoValue) -> Self {
        match reason {
            NoValue::NotApplicable(text) => Self::NotApplicable(text),
            NoValue::Unknown(text) => Self::NotAssessed(text),
        }
    }
}

impl NoValue {
    /// For a file that could not be read. A missing file is the caller's
    /// business, because its meaning differs between probes.
    fn unreadable(path: &str, error: &std::io::Error) -> Self {
        Self::Unknown(if error.kind() == ErrorKind::PermissionDenied {
            format!("reading {path} needs root")
        } else {
            format!("cannot read {path}: {error}")
        })
    }
}
