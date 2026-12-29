//! Shared data model for the host scanner.
//!
//! This crate performs no I/O. Every other crate may depend on it. The types
//! that appear in reports can be serialised.

use std::fmt;
use std::net::SocketAddr;

use serde::Serialize;

/// Packaging system, which decides how versions are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Scheme {
    /// Debian, Ubuntu and derivatives.
    Deb,
    /// Red Hat, Rocky, AlmaLinux and other RPM distributions.
    Rpm,
    /// Alpine.
    Apk,
}

/// How sure the scanner is about a conclusion. Ordered from least to most sure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Inferred from indirect evidence.
    Low,
    /// Likely, but an input was missing.
    Medium,
    /// Based on direct evidence.
    High,
}

/// Where a package came from. This decides which advisory feed may be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Provenance {
    /// Built by the distribution that owns `ecosystem`.
    Distro {
        /// OSV ecosystem name, such as `Ubuntu:24.04:LTS`.
        ecosystem: String,
    },
    /// Built by someone else. Distribution advisories must not be applied.
    ThirdParty {
        /// Repository origin, such as `Docker`.
        origin: String,
    },
    /// No evidence either way.
    Unknown,
}

/// One installed binary package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Packaging system.
    pub scheme: Scheme,
    /// Binary package name.
    pub name: String,
    /// Full binary version, including any epoch.
    pub version: String,
    /// Architecture as the package manager spells it.
    pub arch: String,
    /// Source package name.
    pub source_name: String,
    /// Source version. It can differ from `version`.
    pub source_version: String,
    /// RPM module stream, if any.
    pub module_stream: Option<String>,
    /// Where the package came from.
    pub provenance: Provenance,
    /// How sure `provenance` is.
    pub provenance_confidence: Confidence,
}

/// The distribution on the scanned system.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Os {
    /// Name for display, such as `Pop!_OS 24.04 LTS`.
    pub name: String,
    /// OSV ecosystem whose advisories apply. `None` if unsupported.
    pub ecosystem: Option<String>,
    /// Name of the release whose advisories apply, such as `noble`.
    pub codename: String,
    /// A second ecosystem that lists fixes for this minor release only, such as
    /// `Red Hat:9.4`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minor_ecosystem: Option<String>,
}

/// The kernel in use, on a live system.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RunningKernel {
    /// Output of `uname -r`.
    pub release: String,
    /// Index into [`Inventory::packages`] of the package that installed it.
    pub package: Option<usize>,
    /// Content of its build configuration. Empty if it was not found.
    #[serde(skip)]
    pub config: Vec<u8>,
    /// Content of `/proc/modules`.
    #[serde(skip)]
    pub modules: Vec<u8>,
    /// Patches that were applied to it while it runs.
    pub live_patches: Vec<String>,
    /// What it says about flaws of the processor.
    pub processor_flaws: Vec<ProcessorFlaw>,
}

/// A flaw of the processor, in the words of the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessorFlaw {
    /// Name, such as `spectre_v2`.
    pub name: String,
    /// `Not affected`, `Vulnerable…` or `Mitigation: …`.
    pub state: String,
}

impl ProcessorFlaw {
    /// Whether the kernel says that nothing protects this machine, or not
    /// enough.
    #[must_use]
    pub fn is_open(&self) -> bool {
        // `KVM: Vulnerable` and `Mitigation: …; SMT vulnerable` exist too.
        self.state.starts_with("Vulnerable") || self.state.contains(": Vulnerable")
    }
}

/// A program that still uses files that were deleted or replaced since it was
/// started, usually by an update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutdatedProcess {
    /// Program.
    pub program: String,
    /// Its processes.
    pub pids: Vec<u32>,
    /// The old files.
    pub files: Vec<String>,
}

/// Transport protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// A socket that accepts connections or messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listener {
    /// Transport protocol.
    pub protocol: Protocol,
    /// Bound address.
    pub address: SocketAddr,
    /// Program that holds it. `None` if its process is not visible to us.
    pub program: Option<String>,
    /// Index into [`Inventory::packages`] of the package with that program.
    pub package: Option<usize>,
}

impl Listener {
    /// Whether other machines may be able to reach it. Firewalls are not
    /// considered.
    #[must_use]
    pub fn is_exposed(&self) -> bool {
        !self.address.ip().is_loopback()
    }
}

/// Everything collected from the host.
#[derive(Debug, Clone, Default)]
pub struct Inventory {
    /// The distribution.
    pub os: Os,
    /// Installed packages.
    pub packages: Vec<Package>,
    /// `None` when scanning a directory instead of the live system.
    pub running_kernel: Option<RunningKernel>,
    /// Listening sockets. `None` when scanning a directory.
    pub listeners: Option<Vec<Listener>>,
    /// Programs to restart.
    pub outdated: Vec<OutdatedProcess>,
    /// Processes that could not be checked for old files.
    pub hidden_processes: usize,
    /// Anything that could not be collected.
    pub gaps: Vec<CoverageGap>,
}

/// Marks a source package in a feed that otherwise names binary packages.
pub const SOURCE_PREFIX: &str = "source:";

/// Whether a feed names source packages or binary packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameKind {
    /// Look up the source name and compare the source version.
    Source,
    /// Look up the binary name and compare the binary version.
    Binary,
}

/// One span of affected versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRange {
    /// First affected version. `None` means from the beginning.
    pub introduced: Option<String>,
    /// First version that is no longer affected.
    pub fixed: Option<String>,
    /// Last affected version, inclusive.
    pub last_affected: Option<String>,
}

/// Affected versions of one package in one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Affected {
    /// OSV ecosystem name.
    pub ecosystem: String,
    /// Package name, interpreted according to `name_kind`.
    pub name: String,
    /// Whether `name` is a source or binary package.
    pub name_kind: NameKind,
    /// RPM module stream this entry applies to.
    pub module_stream: Option<String>,
    /// Affected ranges.
    pub ranges: Vec<VersionRange>,
    /// Affected versions listed one by one. A match here or in `ranges` counts.
    pub versions: Vec<String>,
    /// The vendor's rating for this release, if it rates each release.
    pub urgency: Option<String>,
    /// The vendor's plans, such as "Will not fix".
    pub note: Option<String>,
}

/// Severity as published. The scanner does not invent scores.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Severity {
    /// Rating in the vendor's own words.
    pub vendor: Option<String>,
    /// CVSS vector string.
    pub cvss_vector: Option<String>,
}

/// One advisory from one feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    /// Identifier used by the feed, such as `RHSA-…` or `DEBIAN-CVE-…`.
    pub native_id: String,
    /// CVE identifiers, taken from both `upstream` and `aliases` in OSV.
    pub cves: Vec<String>,
    /// Published severity.
    pub severity: Severity,
    /// Affected packages.
    pub affected: Vec<Affected>,
}

/// Comparable severity, derived from the vendor's rating or else from CVSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rating {
    /// The vendor sees no practical impact.
    Negligible,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

/// Who can install a fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Every user of the distribution.
    Standard,
    /// Only machines with an Ubuntu Pro subscription.
    UbuntuPro,
    /// Only machines with extended support for one minor release of RHEL.
    ExtendedSupport,
}

/// Conclusion about one vulnerability in one package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Status {
    /// Vulnerable, and a fixed version exists.
    Affected {
        /// First fixed version.
        fixed_in: String,
        /// Who can install it.
        channel: Channel,
    },
    /// Vulnerable, and no fixed version is known.
    AffectedNoFix,
    /// The fix is installed, but the old kernel is still running.
    FixedPendingRestart {
        /// First fixed version.
        fixed_in: String,
        /// Fixed version on disk.
        installed: String,
    },
}

/// Order in which findings should be handled. The most urgent tier sorts first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Known to be exploited.
    ActNow,
    /// Likely to be exploited, or severe and exposed.
    High,
    /// Fix in the normal patch cycle.
    Planned,
    /// Everything else.
    Low,
}

/// One vulnerability in one source package.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    /// CVE identifier, or the notice identifier if no CVE is assigned.
    pub id: String,
    /// Advisories that support this finding.
    pub advisories: Vec<String>,
    /// Source package name.
    pub source_package: String,
    /// Version that was compared.
    pub version: String,
    /// Installed binary packages built from it.
    pub binaries: Vec<String>,
    /// Conclusion.
    pub status: Status,
    /// Published severity.
    pub severity: Severity,
    /// Comparable severity. `None` means nobody has scored it.
    pub rating: Option<Rating>,
    /// How sure the match is.
    pub confidence: Confidence,
    /// Anything unusual about how this conclusion was reached.
    pub reasons: Vec<String>,
    /// For kernel vulnerabilities, whether the code is there at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applicability: Option<Applicability>,
    /// How urgent it is.
    pub priority: Priority,
    /// Why this finding is hidden, if a user decided so.
    pub suppressed_by: Option<String>,
}

/// Whether the vulnerable code is part of the running kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Applicability {
    /// Active: built in, or in a loaded module.
    Present {
        /// The module, if it is not built in.
        module: Option<String>,
    },
    /// In a module that is not loaded. Many load when they are needed, also on
    /// behalf of ordinary users.
    Loadable {
        /// The module.
        module: String,
    },
    /// Left out when this kernel was built.
    NotPresent {
        /// Evidence.
        reason: String,
    },
    /// Not known.
    Unknown,
}

/// How urgent a finding is, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Priority {
    /// Order in which to act.
    pub tier: Tier,
    /// The facts that decided the tier.
    pub reasons: Vec<String>,
    /// EPSS probability of exploitation within 30 days, from 0 to 1.
    pub epss: Option<f64>,
    /// Date the CVE was added to the CISA catalog of exploited vulnerabilities.
    pub kev_added: Option<String>,
    /// Addresses on which the package accepts connections from other machines.
    pub exposed_on: Vec<String>,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            tier: Tier::Low,
            reasons: Vec::new(),
            epss: None,
            kev_added: None,
            exposed_on: Vec::new(),
        }
    }
}

/// Something that could not be assessed. Never report these as clean.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "gap", rename_all = "snake_case")]
pub enum CoverageGap {
    /// The distribution or release is not supported.
    UnsupportedOs {
        /// Distribution name.
        name: String,
    },
    /// No advisory feed covers this package.
    NoFeed {
        /// Package name.
        package: String,
        /// Installed version.
        version: String,
        /// Where the package came from.
        origin: String,
    },
    /// The running kernel was not installed by any package.
    UnknownKernel {
        /// Output of `uname -r`.
        release: String,
    },
    /// The local copy of a feed is too old.
    StaleFeed {
        /// Feed name.
        source: String,
        /// Days since the last successful check.
        age_days: u32,
    },
    /// Data about exploitation is missing, so priorities rest on severity.
    NoSignals,
    /// The distribution release no longer receives security updates.
    EolRelease {
        /// OSV ecosystem name.
        ecosystem: String,
    },
    /// The check needs more privilege than the scanner has.
    NeedsPrivilege {
        /// Check that was skipped.
        check: String,
    },
    /// Input could not be parsed.
    ParseError {
        /// File, package or advisory that failed.
        item: String,
        /// What went wrong.
        detail: String,
    },
}

/// The advisory database could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot read the advisory database: {}", self.0)
    }
}

impl std::error::Error for StoreError {}

/// Read access to the advisory database.
pub trait AdvisoryStore {
    /// How this ecosystem names packages. `None` means no feed is loaded,
    /// which must be reported as [`CoverageGap::NoFeed`].
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    fn name_kind(&self, ecosystem: &str) -> Result<Option<NameKind>, StoreError>;

    /// Whether the vendor keeps a record for `cve`, even if it lists other
    /// releases or packages only.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    fn has_record(&self, ecosystem: &str, cve: &str) -> Result<bool, StoreError>;

    /// Advisories about `name` in `ecosystem`. Each one lists only the
    /// affected entries for that package and ecosystem.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be read.
    fn lookup(&self, ecosystem: &str, name: &str) -> Result<Vec<Advisory>, StoreError>;
}
