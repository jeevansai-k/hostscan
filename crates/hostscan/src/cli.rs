//! Command line.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hs_types::Rating;

#[derive(Parser)]
#[command(
    version,
    about = "Scans a Linux host for known vulnerabilities and unsafe settings, offline."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Find known vulnerabilities in packages and the running kernel.
    ///
    /// Reads the system, changes nothing, uses no network. As root it can also
    /// tell which vulnerable programs accept connections.
    ///
    /// Exit status: 0 nothing found, 1 vulnerabilities at or above --fail-on,
    /// 2 the scan failed, 3 nothing found but parts could not be assessed.
    #[command(verbatim_doc_comment)]
    Scan(ScanArgs),
    /// Find unsafe settings, such as SSH, sudo, kernel and file permissions.
    ///
    /// Reads the system, changes nothing, uses no network. Some checks need root.
    ///
    /// Exit status: 0 all checks passed, 1 failed checks at or above --fail-on,
    /// 2 the audit failed, 3 nothing failed but some checks were not possible.
    #[command(verbatim_doc_comment)]
    Audit(AuditArgs),
    /// List the installed packages as a CycloneDX document (SBOM).
    ///
    /// Reads the system, changes nothing, uses no network.
    Sbom(SbomArgs),
}

impl Command {
    pub(crate) fn common(&self) -> &CommonArgs {
        match self {
            Self::Scan(args) => &args.common,
            Self::Audit(args) => &args.common,
            Self::Sbom(args) => &args.common,
        }
    }
}

#[derive(Args)]
pub(crate) struct CommonArgs {
    /// Check the system in this directory, such as a mounted disk.
    #[arg(long, default_value = "/")]
    pub(crate) root: PathBuf,
    /// Write the report to this file, readable only by you.
    #[arg(long, short)]
    pub(crate) output: Option<PathBuf>,
    /// Fail if the kernel cannot restrict file access (needs Linux 5.13).
    #[arg(long)]
    pub(crate) require_sandbox: bool,
}

#[derive(Args)]
pub(crate) struct ReportArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Table)]
    pub(crate) format: Format,
    /// Lowest severity that makes the exit status 1. Vulnerabilities that
    /// nobody has scored count as medium.
    #[arg(long, value_enum, default_value_t = Threshold::Medium)]
    pub(crate) fail_on: Threshold,
}

#[derive(Args)]
pub(crate) struct SbomArgs {
    #[command(flatten)]
    pub(crate) common: CommonArgs,
}

#[derive(Args)]
pub(crate) struct ScanArgs {
    #[command(flatten)]
    pub(crate) common: CommonArgs,
    #[command(flatten)]
    pub(crate) report: ReportArgs,
    /// Directory with the advisory database [default: ~/.local/share/hostscan
    /// if it exists, or else /var/lib/hostscan]
    #[arg(long, env = "HOSTSCAN_DB")]
    pub(crate) db: Option<PathBuf>,
    /// List each vulnerability instead of one line per package.
    #[arg(long)]
    pub(crate) all: bool,
    /// Check the settings too, as `audit` does. The JSON report then has the
    /// parts `scan` and `audit`, and the exit status is about the scan only.
    #[arg(long, requires = "format")]
    pub(crate) with_audit: bool,
    /// Hide the findings that this file makes exceptions for.
    #[arg(long, value_name = "FILE")]
    pub(crate) suppress: Vec<PathBuf>,
    /// Hide findings that this OpenVEX document says do not apply.
    #[arg(long, value_name = "FILE")]
    pub(crate) vex: Vec<PathBuf>,
}

#[derive(Args)]
pub(crate) struct AuditArgs {
    #[command(flatten)]
    pub(crate) common: CommonArgs,
    #[command(flatten)]
    pub(crate) report: ReportArgs,
    /// Use the rules in this file instead of the built-in ones.
    #[arg(long, value_name = "FILE")]
    pub(crate) rules: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Format {
    Table,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Threshold {
    Negligible,
    Low,
    Medium,
    High,
    Critical,
    Never,
}

impl Threshold {
    pub(crate) fn reached_by(self, rating: Option<Rating>) -> bool {
        let limit = match self {
            Self::Negligible => Rating::Negligible,
            Self::Low => Rating::Low,
            Self::Medium => Rating::Medium,
            Self::High => Rating::High,
            Self::Critical => Rating::Critical,
            Self::Never => return false,
        };
        rating.unwrap_or(Rating::Medium) >= limit
    }
}
