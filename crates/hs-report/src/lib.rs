//! Renders results as a table or JSON.
//!
//! Package and advisory text comes from outside. Before it reaches a terminal,
//! control characters are replaced, because they could hide or forge output.

mod audit;
mod sbom;
mod table;

use std::io::{self, Write};

use hs_audit::CheckResult;
use hs_types::{CoverageGap, Finding, Os, OutdatedProcess, ProcessorFlaw, RunningKernel};
use serde::Serialize;

pub use audit::render as render_audit;
pub use sbom::render as render_sbom;
pub use table::{printable, render as render_table};

/// Raised when a field is removed or changes its meaning.
const JSON_FORMAT: u32 = 1;

/// The result of one scan.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Version of this structure.
    pub format: u32,
    /// The distribution.
    pub os: Os,
    /// The running kernel. `None` if the target is not the live system.
    pub kernel: Option<String>,
    /// The advisory data used.
    pub database: Database,
    /// Number of installed packages.
    pub installed_packages: usize,
    /// Number of installed packages that were compared with a feed.
    pub assessed_packages: usize,
    /// Vulnerabilities, most urgent first.
    pub findings: Vec<Finding>,
    /// Flaws of the processor, in the words of the kernel.
    pub processor_flaws: Vec<ProcessorFlaw>,
    /// Programs that still use files from before an update.
    pub outdated: Vec<OutdatedProcess>,
    /// Anything that could not be assessed.
    pub gaps: Vec<CoverageGap>,
    /// Decisions the reader should know about.
    pub notes: Vec<String>,
}

/// The advisory data behind a report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Database {
    /// Feed name.
    pub source: String,
    /// Days since the feed was last checked for changes.
    pub age_days: u32,
    /// Version of the EPSS scores.
    pub epss: Option<String>,
    /// Version of the CISA catalog of exploited vulnerabilities.
    pub kev: Option<String>,
}

/// The result of one audit.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    /// Version of this structure.
    pub format: u32,
    /// The distribution.
    pub os: Os,
    /// One result per rule.
    pub results: Vec<CheckResult>,
}

impl AuditReport {
    /// A report about `os`.
    #[must_use]
    pub fn new(os: Os, results: Vec<CheckResult>) -> Self {
        Self {
            format: JSON_FORMAT,
            os,
            results,
        }
    }
}

impl Report {
    /// An empty report about `os`.
    #[must_use]
    pub fn new(os: Os, kernel: Option<&RunningKernel>, database: Database) -> Self {
        Self {
            format: JSON_FORMAT,
            os,
            kernel: kernel.map(|kernel| kernel.release.clone()),
            database,
            installed_packages: 0,
            assessed_packages: 0,
            findings: Vec::new(),
            processor_flaws: Vec::new(),
            outdated: Vec::new(),
            gaps: Vec::new(),
            notes: Vec::new(),
        }
    }
}

/// Writes the report as JSON.
///
/// # Errors
///
/// Returns an error if `out` cannot be written.
pub fn render_json(report: &impl Serialize, out: &mut dyn Write) -> io::Result<()> {
    write_json(report, out)
}

/// JSON itself allows some characters that control a terminal or reorder the
/// text. They can only be in strings, so they can be escaped afterwards.
fn write_json(document: &impl Serialize, out: &mut dyn Write) -> io::Result<()> {
    let text = serde_json::to_string_pretty(document)?;
    let mut rest = text.as_str();
    while let Some((before, c)) = rest
        .find(|c| !table::is_harmless(c))
        .and_then(|at| Some((rest.get(..at)?, rest.get(at..)?.chars().next()?)))
    {
        out.write_all(before.as_bytes())?;
        write!(out, "\\u{:04x}", u32::from(c))?;
        rest = rest.get(before.len() + c.len_utf8()..).unwrap_or_default();
    }
    writeln!(out, "{rest}")
}
