# Linux host security scanner in Rust: plan review and revised plan

Reviewed 2026-12-28.

**Status, 2026-12-29.** Phases 0 to 5 are built, and a [desktop app](docs/desktop.md) that this plan does not cover. Open: 24 CPU hours of fuzzing for each target, a check of the feeds' terms before publishing bundles, and the choice of licence and name. Results are in [docs](docs/).

**Evidence labels.** *Checked* means I tested it on 2026-12-28 against the live feed, crates.io, or the development host (Pop!_OS 24.04). **VERIFY** means unconfirmed. *Assumption* means a choice you can overrule.

---

## 1. Change log

| Change | Source | Rationale |
|---|---|---|
| Match key is set per feed: source name for Debian, Ubuntu and Alpine; binary name for Red Hat and Rocky OSV records | both, corrected | The new plan says "source, not binary". *Checked:* for Debian 12, `libssl3` returns 0 vulnerabilities and `openssl` returns 65, but Red Hat and Rocky records list binary RPMs (`openssl-libs`, `openssl-devel`). One global rule breaks one family or the other. |
| Offline database from phase 1; no online OSV queries | new, reordered | The new plan builds an online MVP, then replaces it. *Checked:* OSV batch queries return only `id` and `modified`, so online mode needs a fetch per advisory and also discloses the package inventory. |
| Package provenance check before matching | original | *Checked:* the development host's running kernel comes from `pop-os-release`, but its source package is `linux`, the same name Ubuntu uses. Matching it against Ubuntu's fixed versions gives meaningless results in both directions. |
| Coverage is a first-class output (`NoFeed`, `NotAssessed`, `StaleFeed`) | original | A scanner that prints "0 vulnerabilities" for a package it has no data on is worse than none. |
| NVD removed from matching and from the required feeds | both, strengthened | Since 15 April 2026 [NIST enriches only prioritised CVEs](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth), so CPE matching now also has growing false negatives. *Checked:* sampled Debian, Ubuntu, Red Hat and Alpine OSV records already carry CVSS vectors. |
| Red Hat CSAF VEX added beside OSV | original | *Checked:* all 15 sampled Red Hat OSV records for `openssl` had a fix. They are errata, so unfixed CVEs are missing. The VEX archive supplies them. |
| Join KEV and EPSS through OSV `upstream`, not `aliases` | original | *Checked:* in every distro record sampled, `aliases` was empty and the CVE was in `upstream`. |
| `matcher` is the only matching crate; `core` holds types only | new, corrected | The new plan puts the matching engine in both `core` and `matcher`. |
| Scanner and database updater are separate binaries | original | The process that reads root-only files links no network code, which can be tested with `cargo tree`. |
| `--root <dir>` scanning moved from phase 4 to phase 1 | both, reordered | Golden tests on images need it from the first release. |
| Fuzzing and dependency checks (`cargo deny`) moved from phase 5 to phase 0 | both, reordered | Untrusted parsers exist from phase 1. |
| Version comparators written in-house, tested against the real tools | both | They are small and are the correctness core. Existing crates serve as extra test oracles. |
| Rules in TOML, not YAML | new, changed | In YAML 1.1 an unquoted `no` is a boolean, and sshd values are `yes` and `no`. *Checked:* `serde_yaml` is marked deprecated. |
| Closed set of rule probes; no shell commands | original | A rule file that can run commands as root is a remote-execution channel. |
| Running kernel is matched, not the newest installed one | original | *Checked:* the development host has four kernels installed. |
| Kernel config and module data annotate findings, never remove them | new, constrained | An unloaded module can often still be auto-loaded. |
| Prioritisation uses explained tiers, not a weighted score | new, specified | A weighted sum of CVSS and EPSS has no defined meaning and cannot be explained to a user. |
| Prioritisation and config audit come before RPM support | new, reordered | They are the differentiator, so they should be proven before paying for breadth. |
| "Signed feeds" split into upstream authenticity and our own bundle signature | both, corrected | *Checked:* I found no signature file beside the OSV Debian dump, while Red Hat publishes `.asc` and `.sha256`. Our signature proves what we built, not what upstream wrote. |
| Build-or-adopt gate at the end of phase 1 | original | Package matching alone does not justify a new tool. |

## 2. Rejected ideas

| Idea | Source | Reason |
|---|---|---|
| CPE matching against NVD, even as a fallback | new (listed as a feed) | Ignores backports and now has thinner CPE data. A package without a feed is reported as `NoFeed`. |
| OSV online batch queries as the MVP | new | Discloses inventory, needs one follow-up request per advisory, and is thrown away in the next phase. |
| Language lockfiles | new | Lockfiles belong to source repositories. OSV-Scanner covers them, and they would add a dozen parsers. |
| pacman in version 1 | new | Arch is rolling, needs another comparator, and has a separate tracker. Revisit after 1.0. |
| tokio, `sqlx` | new | Nothing here needs concurrent I/O at scale. `rusqlite` and a blocking HTTP client in the updater are enough. |
| Linking `librpm` | original candidate | A C parser for untrusted input, and it complicates a static musl build. |
| SARIF and HTML output in version 1 | new | SARIF is built around source file locations. HTML adds an injection surface. JSON can feed both later. |
| SPDX output | new | CycloneDX is enough for a host SBOM. *Checked:* `spdx-rs` was last published in 2023. |
| Shipping CIS Benchmark text or claiming CIS compliance | new ("CIS-style") | [Benchmark PDFs are CC BY-NC-SA](https://mitre.github.io/cis-bench/about/licensing). Write original rules and cite only control numbers, after a licence check (**VERIFY**). |
| Automatic remediation | original candidate | Requires write access and turns a read-only tool into a risky one. Print the command instead. |
| Percentage agreement with Grype as a quality target | existing (implied by "comparison") | Tools can share the same mistake. Every disagreement is explained instead. |
| Full TUF for database updates | original candidate | *Checked:* the `tuf` crate is still a beta (0.3.0-beta14). A signed manifest with version and expiry covers rollback and freeze attacks. Trade-off: weaker key rotation. |

## 3. Top five failure modes and mitigations

| # | Failure | Early signal | Mitigation added |
|---|---|---|---|
| 1 | **Silent false negatives**: derivative distros, third-party repositories, end-of-life releases or stale feeds look clean | Packages with no feed are not counted anywhere | Provenance check, coverage table in every report, exit code 3 for incomplete coverage, per-feed maximum age |
| 2 | **Kernel noise destroys trust** | *Checked:* OSV returns more than 1,000 IDs for Ubuntu 24.04 `linux` 6.8.0-31.31 | Match the running kernel only, collapse to one "update kernel" action, list individually only KEV or high-EPSS CVEs |
| 3 | **Scope collapse**: the project becomes a weaker Trivy | Phase 1 slips past 7 weeks, or work starts on lockfiles or images | Explicit non-goals, build-or-adopt gate after phase 1, breadth deferred to phase 3 |
| 4 | **Feed maintenance outpaces the maintainer** | A feed changes shape and records drop silently | Few feeds, contract tests on live samples, build fails if record count falls more than 10% (*assumption*), last good database retained |
| 5 | **The scanner becomes the vulnerability**: parser bug under root, or a hijacked release | A new dependency in a parser crate, or a CI token with wide scope | Broker and sandbox, no network code in the scanner, fuzzing from phase 0, SHA-pinned CI actions, release key outside CI. The [March 2026 Trivy compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) shows this happens to scanners. |

---

## 4. Revised plan

### 4.1 Scope

**Goal.** On one Linux host, answer three questions with evidence: which installed packages and which running kernel have known vulnerabilities, which settings are unsafe, and what to fix first.

**In scope for 1.0:** Debian, Ubuntu and mapped Ubuntu derivatives; RHEL 9, Rocky 9 and AlmaLinux 9; Alpine; live host and mounted root filesystem.

**Not in 1.0:** language lockfiles, container registries, exploit checks, remediation, remote or agent mode, a web interface, Fedora, Amazon Linux, Oracle Linux, Arch. *Checked:* OSV has no Fedora, Amazon or Oracle ecosystem, so each would need its own feed.

### 4.2 Why build rather than adopt

For package CVE matching alone, **adopt Grype**. Building is justified only by the combination below.

| Tool | What it does well | Gap this project targets |
|---|---|---|
| [OSV-Scanner](https://github.com/google/osv-scanner) | Lockfiles, layer-aware container scanning, offline mode | Not a host auditor |
| [Grype](https://oss.anchore.com/docs/architecture/grype/) | Source and binary matching, VEX, KEV and EPSS sorting | No host configuration audit |
| [Trivy](https://trivy.dev/docs/dev/target/rootfs/) | Broad coverage, including host root filesystems | Documented misconfiguration scanners target infrastructure-as-code, not live sshd or sysctl state |
| [Vuls](https://github.com/future-architect/vuls) | Agentless host scanning, warns when a kernel update awaits reboot | **Closest competitor.** *Checked:* equal at finding vulnerabilities on Debian and Ubuntu, does not support Pop!_OS, needs a 17 GB database |
| Lynis, OpenSCAP | Host configuration audit (*from general knowledge*, **VERIFY** current scope) | Not combined with CVE prioritisation |

The differentiator is **context that joins the two halves**: a vulnerable package that owns a listening socket, a fix that is installed but not running, a SUID file no package owns, and a plain statement of what could not be assessed. Speed and a single Rust binary are conveniences, not reasons to build.

### 4.3 Decisions on conflicts

| Conflict | Decision | Rationale | Trade-off accepted |
|---|---|---|---|
| Online MVP or offline support | Offline only | Privacy, and one code path | Large first download |
| Source or binary matching | Per-feed key | Feeds differ | Builder must record name kind |
| One binary or least privilege | Two binaries | Privileged process has no network code | Two files to ship |
| YAML or TOML | TOML | No implicit booleans | Less familiar to Ansible users |
| Breadth first or audit first | Audit first | Proves the differentiator | RPM users wait |
| NVD as feed or not | Not required | Matching data is unreliable, CVSS is already in OSV | Some CVEs lack a score and show `unscored` |
| Kernel config removes findings or annotates | Annotates | A wrong removal hides a real bug | More findings remain visible |
| Fact: is "signed feeds" achievable for every source? | No | OSV dump has no signature that I found | OSV authenticity rests on TLS. Confirm by asking the OSV maintainers |

### 4.4 Workspace layout

`hostscan` is a placeholder name. Each crate depends only on crates listed above it, so there are no cycles.

| Crate | Responsibility | Public interface | Depends on |
|---|---|---|---|
| `hs-types` | Data model and traits. No I/O | `Package`, `Inventory`, `Finding`, `Status`, `AdvisoryStore` | none |
| `hs-vercmp` | Debian, RPM and apk version ordering | `compare(Scheme, &str, &str) -> Result<Ordering, VersionError>` | `hs-types` |
| `hs-fsroot` | Reads confined to a root, with size limits and no escape through symlinks | `Root::open`, `Root::read`, `Root::list` | none |
| `hs-sandbox` | Landlock, seccomp, privileged file broker | `enter(Profile)`, `Broker::request(FileId)` | `hs-fsroot` |
| `hs-inventory` | Distro detection, package databases, file ownership, provenance, running kernel, listening sockets | `collect(&Root) -> Inventory` | `hs-types`, `hs-fsroot` |
| `hs-vulndb` | SQLite schema and read-only access; verifies bundles | `Db::open_verified`, implements `AdvisoryStore` | `hs-types` |
| `hs-match` | Pure matching. No I/O | `match_all(&Inventory, &dyn AdvisoryStore) -> Assessment` | `hs-types`, `hs-vercmp` |
| `hs-kernel` | Kernel applicability evidence | `annotate(&mut [Finding], &KernelFacts)` | `hs-types`, `hs-fsroot` |
| `hs-audit` | Rule loading, probes, evaluation | `load_rules`, `evaluate(&[Rule], &Root, &Inventory) -> Vec<CheckResult>` | `hs-types`, `hs-fsroot` |
| `hs-policy` | VEX, suppressions, priority tiers | `apply(Vec<Finding>, &Policy) -> Vec<Finding>` | `hs-types`, `hs-vercmp` |
| `hs-report` | Terminal, JSON, CycloneDX. Escapes all untrusted text | `render(&Report, Format, &mut dyn Write)` | `hs-types` |
| `hs-feeds` | Downloads, normalises and builds the database. **Only crate with network access** | `update(Feed, &Path, &Options)` | `hs-types`, `hs-vulndb`, `hs-vercmp` |
| `hostscan` (binary) | `scan`, `audit`, `sbom`, `explain <CVE>` | command line | all except `hs-feeds` |
| `hostscan-db` (binary) | `update`, `import <bundle>`, `status` | command line | `hs-feeds` |

**Crate choices** (*existence and activity checked on crates.io*; APIs still **VERIFY**):

- Use: `clap`, `serde`, `toml`, `rusqlite`, `rayon`, `tracing`, `landlock`, `seccompiler`, `rustix`, `minisign-verify`, `cyclonedx-bom`, `proptest`, `arbitrary`; `ureq` and `zstd` in `hs-feeds` only.
- Evaluate in a spike: `csaf` (0.7.3).
- Test oracles only: `debversion`, `rpm-version`, `apk-version`.
- Avoid: `rpmdb` (wrong file paths, crashes on damaged input, see [the spike](docs/spikes/rpmdb-crate.md)), `serde_yaml` (deprecated) and `openvex` (last published 2023; define the few fields needed directly).

### 4.5 Data model

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme { Deb, Rpm, Apk }

/// Where the package came from. Decides which feed may be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    Distro { ecosystem: String },      // e.g. "Ubuntu:24.04:LTS"
    ThirdParty { origin: String },     // e.g. "pop-os-release", "Docker"
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Package {
    pub scheme: Scheme,
    pub name: String,
    pub version: String,               // full string, epoch included
    pub arch: String,
    pub source_name: String,
    pub source_version: String,        // may differ from `version`
    pub module_stream: Option<String>, // RPM modularity
    pub provenance: Provenance,
    pub provenance_confidence: Confidence,
}

/// Everything collected from the host. Input to matching, policy and audit.
#[derive(Debug, Clone)]
pub struct Inventory {
    pub ecosystem: Option<String>,     // None = unsupported distro
    pub packages: Vec<Package>,
    pub file_owners: std::collections::HashMap<std::path::PathBuf, usize>, // index into packages
    pub running_kernel: Option<usize>, // index into packages
    pub listeners: Vec<Listener>,
    pub gaps: Vec<CoverageGap>,
}

#[derive(Debug, Clone)]
pub struct Listener {
    pub address: std::net::SocketAddr,
    pub package: Option<usize>,        // None = owner not visible without root
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence { Low, Medium, High }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameKind { Source, Binary }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRange {
    pub introduced: Option<String>,    // None = from the beginning
    pub fixed: Option<String>,         // exclusive
    pub last_affected: Option<String>, // inclusive
}

#[derive(Debug, Clone)]
pub struct Affected {
    pub ecosystem: String,
    pub name: String,
    pub name_kind: NameKind,
    pub module_stream: Option<String>,
    pub ranges: Vec<VersionRange>,
    pub versions: Vec<String>,         // explicit list, OR-ed with ranges
    pub vendor_status: Option<VendorStatus>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorStatus { NotAffected, Affected, WontFix, Deferred, UnderInvestigation }

#[derive(Debug, Clone)]
pub struct Severity {
    pub vendor: Option<String>,        // kept in the vendor's own words
    pub cvss_vector: Option<String>,
    pub cvss_source: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Advisory {
    pub native_id: String,             // DEBIAN-CVE-…, RHSA-…, RLSA-…
    pub cves: Vec<String>,             // from OSV `upstream` and `aliases`
    pub withdrawn: bool,
    pub severity: Severity,
    pub affected: Vec<Affected>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Affected { fixed_in: String },
    AffectedNoFix { vendor: Option<VendorStatus> },
    FixedPendingRestart { running: String, installed: String },
    NotAffected { reason: String },
    UnderInvestigation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier { ActNow, High, Planned, Low }

#[derive(Debug, Clone)]
pub struct Finding {
    pub cves: Vec<String>,
    pub source_package: String,
    pub binaries: Vec<String>,
    pub status: Status,
    pub severity: Severity,
    pub epss: Option<f32>,
    pub kev: bool,
    pub tier: Tier,
    pub reasons: Vec<String>,          // why it matched, why this tier
    pub confidence: Confidence,
    pub suppressed_by: Option<String>, // stays in JSON output
}

/// Everything that could not be assessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageGap {
    NoFeed { package: String, origin: String },
    StaleFeed { source: String, age_days: u32 },
    EolRelease { ecosystem: String },
    NeedsPrivilege { check: String },
    ParseError { path: String, detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suppression {
    pub cve: String,
    pub source_package: String,
    pub version: Option<String>,       // None = any version
    pub justification: String,         // required, OpenVEX vocabulary
    pub author: String,
    pub expires: String,               // required, ISO date
}

pub trait AdvisoryStore {
    fn lookup(&self, ecosystem: &str, name: &str, kind: NameKind) -> Vec<Advisory>;
    fn name_kind(&self, ecosystem: &str) -> Option<NameKind>; // None = no feed
}
```

### 4.6 Feeds

| Source | Use | Phase | Notes |
|---|---|---|---|
| OSV Debian | Matching | 1 | 95 MB zip. Records include unfixed CVEs |
| OSV Ubuntu | Matching | 1 | **1.0 GB zip.** Records also carry Ubuntu's own priority and separate `Ubuntu:Pro` ecosystems |
| CISA KEV | Priority | 2 | 1,867 entries on 2026-12-23 |
| EPSS daily CSV | Priority | 2 | 3 MB. Follow redirects. The header names the model version (`v2026.06.15`); store it, because scores can jump when it changes |
| Debian tracker JSON | `WontFix` and `Deferred` states | 2 | 105 MB. **VERIFY** field meanings |
| OSV Red Hat | Fixed versions | 3 | Errata only |
| Red Hat CSAF VEX | Unfixed and not-affected states | 3 | Daily `.tar.zst` with `.asc` and `.sha256`, plus `changes.csv` and `deletions.csv` |
| OSV Rocky, AlmaLinux | Matching | 3 | No severity in the Rocky record sampled, so join by CVE. Both dumps were 4 to 5 days old when checked |
| OSV Alpine | Matching | 3 | Cross-check with Alpine secdb, which lists fixes only |
| Linux kernel CNA records | Affected source files | 4 | Records list `programFiles` and git ranges |
| NVD | None | not planned | Optional CVSS source later if `unscored` proves common |

Do not use Red Hat's OVAL v2 for new work: [it will not cover RHEL 10 and later](https://access.redhat.com/security/oval-v2-deprecation-announcement). Do not apply RHEL data to Rocky or AlmaLinux, whose release strings can differ.

**Update and verification flow**

1. Download to a temporary directory over TLS, with limits on size, entry count and decompression ratio.
2. Check upstream signatures where they exist. Record `pgp` or `tls_only` per source.
3. First sync uses the full dump. Later syncs read the directory of the zip file, compare checksums, and fetch only the changed parts. *Checked:* single records are served uncompressed, so fetching one day of Ubuntu changes that way costs more than the full dump.
4. Normalise. Skip withdrawn records. Keep explicit `versions` lists unless the builder proves the ranges cover every listed version, because OSV treats the two as alternatives.
5. Run sanity checks: record counts, known sentinel CVEs, foreign keys.
6. Write a new SQLite file, then rename it into place atomically. Keep the previous one.

**Published bundles (phase 5, optional).** A builder signs a manifest holding the bundle hash, a rising version number, and an expiry date. The client rejects lower versions and expired manifests. `hostscan-db import` installs a bundle on air-gapped hosts.

**Freshness.** The default limit is 7 days for each feed (*assumption*). Age is measured from the last successful check, not from the last upstream change, so a quiet feed is not flagged as stale.

```sql
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;

CREATE TABLE source_snapshot (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  url TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  upstream_modified INTEGER,
  sha256 BLOB NOT NULL,
  record_count INTEGER NOT NULL,
  authenticity TEXT NOT NULL CHECK (authenticity IN ('pgp','tls_only'))
) STRICT;

-- Drives coverage reporting: no row here means NoFeed, never "clean".
CREATE TABLE ecosystem (
  name TEXT PRIMARY KEY,
  snapshot_id INTEGER NOT NULL REFERENCES source_snapshot(id),
  name_kind TEXT NOT NULL CHECK (name_kind IN ('source','binary')),
  includes_unfixed INTEGER NOT NULL CHECK (includes_unfixed IN (0,1)),
  eol_date TEXT
) STRICT;

CREATE TABLE advisory (
  id INTEGER PRIMARY KEY,
  snapshot_id INTEGER NOT NULL REFERENCES source_snapshot(id),
  native_id TEXT NOT NULL,
  vendor_severity TEXT,
  cvss_vector TEXT,
  cvss_source TEXT,
  UNIQUE (snapshot_id, native_id)
) STRICT;

CREATE TABLE advisory_cve (
  advisory_id INTEGER NOT NULL REFERENCES advisory(id),
  cve TEXT NOT NULL,
  PRIMARY KEY (advisory_id, cve)
) STRICT, WITHOUT ROWID;
CREATE INDEX advisory_cve_by_cve ON advisory_cve (cve);

CREATE TABLE affected (
  id INTEGER PRIMARY KEY,
  advisory_id INTEGER NOT NULL REFERENCES advisory(id),
  ecosystem TEXT NOT NULL REFERENCES ecosystem(name),
  package TEXT NOT NULL,
  module_stream TEXT,
  vendor_status TEXT,
  versions_json TEXT
) STRICT;
CREATE INDEX affected_lookup ON affected (ecosystem, package);

CREATE TABLE affected_range (
  affected_id INTEGER NOT NULL REFERENCES affected(id),
  introduced TEXT,
  fixed TEXT,
  last_affected TEXT
) STRICT;
CREATE INDEX affected_range_by_affected ON affected_range (affected_id);

CREATE TABLE cve_signal (
  cve TEXT PRIMARY KEY,
  epss REAL,
  epss_percentile REAL,
  epss_model TEXT,
  epss_date TEXT,
  kev_added TEXT,
  kev_due TEXT
) STRICT;
```

Version comparison happens in Rust, never in SQL.

**Superseded for the advisory tables:** the phase 0 spike measured a [compact schema](docs/spikes/ubuntu-db-size.md) that is six times smaller. Use that one in phase 1.

### 4.7 Matching engine

1. **Identify the distro.** Read `os-release`. Map derivatives with an explicit table, never through `ID_LIKE` alone: Pop!_OS declares `ID_LIKE="ubuntu debian"`, which is ambiguous. Pop!_OS maps to Ubuntu through `UBUNTU_CODENAME`.
2. **List installed packages.** Count only installed states. *Checked:* 13 of 2,781 entries on the development host are removed packages with leftover config (`rc`).
3. **Establish provenance.**
   - Debian family: look up name and version in the apt lists and read the repository's `Origin`. *Checked:* this correctly attributes the development host's kernel to `pop-os-release`.
   - RPM: vendor tag and signing key.
   - If apt lists are missing, as in most container images, assume the distro with medium confidence.
4. **Select the feed.** Third-party packages become `NoFeed`. An ecosystem without a database row becomes `NoFeed`.
5. **Look up by the feed's name kind.** Use the source version with source names and the binary version with binary names. *Checked:* 2,234 of 2,781 packages on the development host have a source name that differs from the binary name, and 75 have a different source version.
6. **Evaluate** `versions` or `ranges`. An unparseable version is a `ParseError`, never "not affected".
7. **Apply vendor status.** First-party vendor VEX overrides aggregated OSV data. Always look up `Ubuntu:Pro` too: *checked*, 6,175 entries for 24.04 exist only there. Label those fixes, and count a Pro fix only if the installed build is a Pro build.
8. **Merge duplicates** by CVE and source package. The CVE record outranks notices, which do not say which release each CVE affects. Debian reports the same issue as `DSA`, `DLA` and `DEBIAN-CVE`; Ubuntu uses `USN` and `UBUNTU-CVE`.
9. **Check what is running.** A fixed kernel that has not been booted becomes `FixedPendingRestart`. Processes still using deleted libraries come in phase 4.

**Version comparison cases that must be tested**

| Scheme | Cases |
|---|---|
| Debian (*all checked with `dpkg --compare-versions`*) | `1.0~rc1 < 1.0`; `1.0~~ < 1.0~`; `1:0.9 > 2.0`; `0:1.0 = 1.0`; `1.0-0 = 1.0`; `1.0 > 1.0-~1`; `1.0-1~deb12u1 < 1.0-1`; `1.0-1+b1 > 1.0-1`; `1.01 = 1.1`; `1.0a < 1.0+` |
| RPM ([rpm-version(7)](https://man7.org/linux/man-pages/man7/rpm-version.7.html)) | Missing epoch equals 0; tilde sorts before the end of the string; caret sorts after it but before a longer version; separators are ignored; `1.05 = 1.5`; `el9` against `el9_4`; module streams must match before versions are compared |
| apk ([apk-package(5)](https://man.archlinux.org/man/apk-package.5.en)) | `_alpha < _beta < _pre < _rc < none < _cvs < _svn < _git < _hg < _p`; letter suffix; `-r` revision; `1.0_p10 > 1.0_p9` |

If an RPM advisory omits an epoch that the installed package has, flag the comparison as low confidence. Treating it as 0 would hide a vulnerability.

**RPM database formats.** RHEL 9 uses SQLite. Copy the database and its write-ahead log to a private temporary directory and open the copy, so the scan needs no write access and sees a consistent state. Older Berkeley DB databases (RHEL 8) and SUSE's `ndb` are out of 1.0 and produce a clear error.

### 4.8 Prioritisation

Tiers are evaluated top to bottom, and the first match wins. Thresholds are *assumptions* to tune on real hosts.

| Tier | Condition |
|---|---|
| `ActNow` | In CISA KEV and affected |
| `High` | EPSS ≥ 0.10; **or** vendor severity high or critical and the package owns a socket listening beyond loopback |
| `Planned` | Vendor severity medium or higher, or `unscored`, with a fix available |
| `Low` | Everything else |

- Within a tier, sort by exposure, then EPSS, then severity, then fix availability.
- Severity precedence is vendor, then CVSS. *Checked:* Ubuntu rates CVE-2024-13176 "low" alongside a separate CVSS vector, reflecting its own packaging.
- Linking a socket to another user's process needs root. Without it, exposure is `unknown` and is reported as `NeedsPrivilege`, not treated as unexposed.
- Every finding lists its reasons, for example "in KEV; owns 0.0.0.0:22".
- Configuration findings use the rule's severity and are listed separately. They have no EPSS, so merging the two lists would invent precision.

**Suppressions.** Local TOML file plus OpenVEX import. Justification, author and expiry are mandatory. Expired entries stop working and produce a warning. Suppressed findings stay in the JSON output and in the summary count.

### 4.9 Configuration audit rules

Rules are data. A rule picks one probe from a fixed list and states an expected value.

- **Probes in 1.0:** `sysctl`, `sshd_option`, `file_mode`, `mount_option`, `kernel_cmdline`, `listening_socket`, `suid_unowned`, `sudoers_option`.
- **Results:** `pass`, `fail`, `not_applicable`, `not_assessed`, `error`. Only `pass` counts as passing.
- **Versioning:** `schema` changes when the format breaks; `revision` rises when a rule's meaning changes. Unknown fields are rejected.

```toml
schema = 1

[[rule]]
id = "ssh-root-login"
revision = 1
title = "SSH must not allow root login with a password"
severity = "high"
platforms = ["debian", "ubuntu", "rhel", "rocky", "almalinux", "alpine"]
rationale = "Password guessing against root gives full control in one step."
remediation = "Set 'PermitRootLogin no' in sshd_config, then reload sshd."

[rule.probe]
type = "sshd_option"
key = "PermitRootLogin"
default = "prohibit-password"

[rule.expect]
op = "one_of"
values = ["no", "prohibit-password", "without-password", "forced-commands-only"]

[[rule]]
id = "kernel-kptr-restrict"
revision = 1
title = "Kernel pointers must be hidden from unprivileged users"
severity = "medium"
platforms = ["*"]
rationale = "Leaked kernel addresses make memory-corruption exploits easier."
remediation = "Set kernel.kptr_restrict = 1 in /etc/sysctl.d/."

[rule.probe]
type = "sysctl"
key = "kernel.kptr_restrict"

[rule.expect]
op = "at_least"
value = 1

[[rule]]
id = "suid-unowned"
revision = 1
title = "SUID files must belong to an installed package"
severity = "high"
platforms = ["debian", "ubuntu", "rhel", "rocky", "almalinux", "alpine"]
rationale = "A SUID file that no package owns is unmanaged and may be a backdoor."
remediation = "Identify the file's origin, then remove it or clear the SUID bit."

[rule.probe]
type = "suid_unowned"
exclude_mounts = ["nfs", "nfs4", "cifs", "fuse", "overlay"]

[rule.expect]
op = "empty"
```

**Probe details that cause wrong answers**

- `sshd_option`: the first value wins, and `Include` files count. If a `Match` block changes the key, report `not_assessed` with the location rather than guess.
- `sysctl`: read the live value from `/proc/sys` and the persisted files. Report drift, because a correct live value may not survive a reboot.
- `suid_unowned`: do not cross filesystems by default. Skip network mounts. Resolve merged `/usr` paths before checking ownership.
- With `--root`, live-only probes (`sysctl`, `listening_socket`, `kernel_cmdline`) return `not_applicable`.

### 4.10 Kernel checks

1. **Find the running kernel.** Map `uname -r` to the package that owns its modules directory. Other installed kernels are listed as information only.
2. **Choose the data.** Distro kernel: distro feed. Vendor kernel without a feed: `NoFeed`, plus an optional and clearly separate "inferred from upstream stable" section at low confidence.
3. **Annotate applicability (experimental).** The database builder maps the CNA's `programFiles` to config symbols through kernel Makefiles. The scanner compares them with `/boot/config-*`.

| Evidence | Annotation | Effect on tier |
|---|---|---|
| Symbol not built | "Code not present in this kernel" | Lowered one tier, still shown |
| Module available but not loaded | "Loadable" | None |
| Module loaded or built in | "Present" | None |
| Mapping unknown | "Unknown" | None |

   *Checked:* the development host has 6,954 module files and about 270 loaded, so treating "not loaded" as "not affected" would hide most of the attack surface.
4. **Read the kernel's own verdicts** from `/sys/devices/system/cpu/vulnerabilities`.
5. **Livepatch.** If `/sys/kernel/livepatch` lists active patches, state that version-based results may overstate exposure. Do not suppress anything.

### 4.11 Security of the scanner

**Threat model.** Package metadata, config files and mounted images are attacker-controlled. So is advisory text. Local unprivileged users may race file reads.

| Control | Detail |
|---|---|
| Unprivileged by default | *Checked:* on the development host the dpkg database and `sshd_config` are world-readable, while `sudoers` and `shadow` are not. Checks that need root return `NeedsPrivilege` |
| Broker for root checks | A small parent opens files from a compiled-in list, read-only, and passes descriptors to an unprivileged worker that does all parsing. Never setuid |
| Sandbox | Landlock read-only rules, and seccomp that denies sockets, `execve` and `ptrace` in the worker. If the kernel lacks Landlock, continue with a warning; `--require-sandbox` makes that fatal |
| No subprocesses | The scanner never runs `rpm`, `dpkg` or `sshd -T` |
| Path safety | `openat2` with `RESOLVE_IN_ROOT` under `--root`; no reads from devices or FIFOs; size limit per file |
| Output safety | Strip control characters and terminal escapes from all untrusted text |
| Memory safety | `#![forbid(unsafe_code)]` everywhere except `hs-sandbox`. SQLite remains C code, so it runs inside the sandbox |
| Report privacy | JSON files are created with mode 0600, since they list the host's weaknesses |

**Fuzz targets:** dpkg status, apt lists, RPM headers, apk database, `os-release`, sshd and sudoers parsers, OSV and CSAF JSON, rule files, and all three comparators.

**Supply chain**

- Commit `Cargo.lock`. Run `cargo deny` on each change and daily. It reads the same RustSec advisories as `cargo audit`, so running both adds nothing. Use `cargo vet` for crates that parse untrusted input.
- Pin CI actions to full commit hashes. Give CI read-only tokens. Keep the release key out of CI.
- Publish checksums, signatures, and binaries built with `cargo auditable`.

### 4.12 Testing

| Layer | Method | Pass condition |
|---|---|---|
| Unit | Tables from 4.7, one malformed fixture per parser | All pass |
| Property | `proptest`: reflexive, antisymmetric, transitive; no panic on any input | 1 million cases per comparator nightly |
| Oracle | Random and real version pairs against `dpkg`, `rpm` and `apk` in containers | Zero disagreements over 10,000 pairs per scheme |
| Golden | Images pinned by digest and a frozen database, compared with reviewed JSON | Exact match |
| Truth sample | 50 findings and 50 non-findings per distro, checked by hand against the vendor's tracker | Zero unexplained errors |
| Differential | OSV-Scanner and Grype on the same images, compared as (CVE, source package) pairs | Every difference recorded as our bug, their bug, data difference or policy |
| Security | Hostile root filesystem: symlink escapes, FIFOs, huge files, escape sequences | No escape, hang or raw control character |

Differences from OSV-Scanner say little about feed errors, because both tools use OSV data. Grype is the more independent check. Run both tools pinned by digest, without network or credentials.

**Seed golden cases** (*checked against OSV*):

- Debian 12, `openssl` 3.0.11-1~deb12u1: CVE-2023-5363, fixed in 3.0.11-1~deb12u2, reported for `libssl3` through its source package.
- Rocky 9, `openssl` 1:3.0.7-24.el9: CVE-2024-6119, fixed in 1:3.0.7-28.el9_4.

### 4.13 Roadmap

Effort is an **estimate** for one experienced Rust developer working full time. The total is 21 to 26 weeks. The new plan's 12 weeks covered more scope and is not realistic.

| Phase | Deliverables | Acceptance criteria | Estimate |
|---|---|---|---|
| **0. Foundations** | Workspace, `hs-types`, Debian comparator, CI with `cargo deny`, first fuzz target; spikes on Ubuntu database size and the `rpmdb` crate | Debian comparator has zero oracle disagreements over 10,000 pairs; a banned dependency fails CI; both spikes end in a written decision | 1 week |
| **1. Debian and Ubuntu, offline** | dpkg inventory, provenance, `--root`, OSV builder with incremental sync, matching, running-kernel selection, coverage, table and JSON output | Debian seed case passes; scan works with networking disabled; `cargo tree -p hostscan` shows no HTTP or TLS crate; the Pop!_OS kernel is reported as `NoFeed`; every Grype difference is explained; under 10 s for 3,000 packages (*assumption*) | 4–5 weeks |
| **Gate** | Compare with Grype and Vuls on three real hosts | Continue only if the tool shows at least one useful result that they miss. Otherwise import Grype JSON and build only audit and prioritisation | included above |
| **2. Audit and priority** | KEV, EPSS, tiers, suppressions, OpenVEX import, 20 to 25 rules, sandbox, broker | Each rule has a passing, failing and not-applicable fixture; worker cannot open a socket or an unlisted file; an expired suppression reappears | 4–5 weeks |
| **3. RPM and Alpine** | RPM and apk comparators and inventories, Red Hat VEX, Rocky, AlmaLinux, Alpine | Oracle passes for both schemes; Rocky seed case passes; an unfixed Red Hat CVE appears as `AffectedNoFix`; a module-stream mismatch produces no finding | 5–6 weeks |
| **4. Kernel depth** | Applicability annotations, livepatch notice, CPU verdicts, deleted-library detection | 30 kernel CVEs reviewed by hand with no wrong "not present" annotation; annotations never remove a finding | 4–5 weeks |
| **5. Release** | Static musl binaries, `.deb`, `.rpm`, systemd timer, CycloneDX, optional signed bundles, docs | Fresh install works on every supported distro; tampered, expired and older bundles are rejected; each fuzz target has 24 CPU-hours without a crash | 3–4 weeks |

**Order check.** Phase 1 needs the comparator and types from phase 0. Phase 2 needs the package ownership data and database from phase 1, and it introduces the broker with the first root-only check. Phase 3 adds feeds behind the existing `AdvisoryStore` trait. Phase 4 needs the running-kernel selection from phase 1 and the tiers from phase 2. Phase 5 needs all targets to exist. Fuzz targets are added in the phase that adds each parser.

**Exit codes:** 0 nothing at or above the threshold, 1 findings at or above it, 2 error, 3 coverage incomplete or feeds stale. Code 1 takes precedence over 3, and the report always shows both conditions.

**Status on 2026-12-28:** phases 0 to 2 are built. See the results of [phase 1](docs/phase-1.md) and [phase 2](docs/phase-2.md), and the [build-or-adopt decision](docs/gate.md): continue, but Vuls is an equal for matching on plain Debian and Ubuntu. Where the code differs from this plan, the code is right.

### 4.14 Assumptions and items to verify

**Assumptions:** one full-time developer; x86_64 and aarch64 only; Linux 5.13 or later for Landlock, with degraded operation below that; local database building is acceptable until phase 5; the numeric thresholds marked above.

**VERIFY before relying on them**

| Item | How to confirm |
|---|---|
| ~~`rpmdb` crate handles RHEL 9 databases and hostile input~~ | **Done:** no. Write our own reader in phase 3. See [the spike](docs/spikes/rpmdb-crate.md) |
| ~~Compact size of the Ubuntu database~~ | **Done:** 49 MB, or 4 MB compressed, for supported releases. See [the spike](docs/spikes/ubuntu-db-size.md) |
| Meaning of the Debian tracker's no-DSA and ignored fields | Debian security tracker documentation |
| ~~Ubuntu Pro ecosystem names for 24.04~~ | **Done:** `Ubuntu:Pro:24.04:LTS`, plus `FIPS-updates` and `Realtime` variants |
| CSAF VEX product identifiers map cleanly to installed RPMs | Parse one daily archive |
| apk database path on current and future Alpine releases | Inspect images |
| Reliability of mapping source files to kernel config symbols | Hand-review 30 CVEs before phase 4 |
| Licence position on citing CIS control numbers | CIS terms, or legal advice for commercial use |
| Redistribution terms of each feed, if bundles are published | Each feed's licence page |

---

## 5. Open questions

1. **Will you host a prebuilt database?** Without one, each Ubuntu user starts with a 1 GB download. With one, you take on a daily build, a signing key, and feed redistribution terms. The plan currently assumes local builds until phase 5.
2. **Which distros must work first, and will the tool be commercial?** If RHEL matters most, phase 3 moves before phase 2. Commercial use rules out CIS text entirely and makes feed licences a blocker.
