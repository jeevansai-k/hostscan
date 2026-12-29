//! The worker process. It opens the files the user named, locks itself in, and
//! only then reads anything from the system.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use hs_audit::{Outcome, Rule, Target, built_in_rules, evaluate, parse_rules};
use hs_fsroot::Root;
use hs_kernel::{Config, Kernel, Modules, Version};
use hs_policy::{Exceptions, exposure, prioritise, rfc3339, today};
use hs_report::{
    AuditReport, Database, Report, render_audit, render_json, render_sbom, render_table,
};
use hs_types::{Advisory, AdvisoryStore, CoverageGap, Inventory, NameKind, Scheme, StoreError};
use hs_vulndb::{
    Db, DbError, KERNEL_FILE, KernelDb, SHARED_DIR, SIGNALS_FILE, SYSTEM_DIR, Signals, feed_name,
    user_dir,
};

use crate::cli::{AuditArgs, Cli, Command, CommonArgs, Format, SbomArgs, ScanArgs};
use crate::support;

/// Data older than this is reported as stale.
const MAX_AGE_DAYS: u32 = 7;
const SECONDS_PER_DAY: u64 = 86_400;

/// Longest list of ports in a message.
const MAX_PORTS: usize = 10;

const FOUND: u8 = 1;
const INCOMPLETE: u8 = 3;

pub(crate) fn run(cli: &Cli) -> Result<ExitCode, String> {
    match &cli.command {
        Command::Scan(args) => scan(args),
        Command::Audit(args) => audit(args),
        Command::Sbom(args) => sbom(args),
    }
}

/// Opens the system and locks the process in. Everything the user named on the
/// command line must be open by now.
fn lock_in(common: &CommonArgs) -> Result<Root, String> {
    let root = Root::open(&common.root)
        .map_err(|error| format!("cannot open {}: {error}", common.root.display()))?;
    // The parent passes its socket as standard input.
    let socket = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|error| format!("no connection to the parent process: {error}"))?;
    let restricted = hs_sandbox::enter(&root).map_err(|error| error.to_string())?;
    if !restricted {
        if common.require_sandbox {
            return Err("this kernel cannot restrict file access (Landlock)".to_owned());
        }
        eprintln!("warning: this kernel cannot restrict which files the scanner reads (Landlock)");
    }
    Ok(root.with_helper(Box::new(hs_sandbox::Client::new(socket))))
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn finish(
    found: bool,
    complete: bool,
    render: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> Result<ExitCode, String> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    render(&mut out)
        .and_then(|()| out.flush())
        .map_err(|error| format!("cannot pass on the report: {error}"))?;
    Ok(match (found, complete) {
        (true, _) => ExitCode::from(FOUND),
        (false, false) => ExitCode::from(INCOMPLETE),
        (false, true) => ExitCode::SUCCESS,
    })
}

fn age_in_days(checked_at: u64) -> u32 {
    let age = today().saturating_sub(checked_at / SECONDS_PER_DAY);
    u32::try_from(age).unwrap_or(u32::MAX)
}

/// Data that comes with the program is in `share`, next to the `bin` folder of
/// the program. In an AppImage, that is not `/usr/share`.
fn shared_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|program| Some(program.parent()?.parent()?.join("share/hostscan")))
        .filter(|dir| dir.exists())
        .unwrap_or_else(|| SHARED_DIR.into())
}

/// The advisory databases that exist. Which one is needed depends on the
/// system, which may only be read after they are open.
struct Databases {
    dir: PathBuf,
    advisories: Vec<(&'static str, Db)>,
    signals: Option<Signals>,
    kernel: Option<KernelDb>,
}

impl Databases {
    fn open(args: &ScanArgs) -> Result<Self, String> {
        let dir = args
            .db
            .clone()
            .or_else(|| user_dir().filter(|dir| dir.exists()))
            .unwrap_or_else(|| SYSTEM_DIR.into());
        let failed = |path: &Path, error| format!("cannot read {}: {error}", path.display());
        let mut advisories = Vec::new();
        for feed in ["debian", "ubuntu", "redhat", "rocky", "almalinux", "alpine"] {
            let path = dir.join(format!("{feed}.db"));
            if path.exists() {
                advisories.push((feed, Db::open(&path).map_err(|error| failed(&path, error))?));
            }
        }
        let path = dir.join(SIGNALS_FILE);
        let signals = if path.exists() {
            Some(Signals::open(&path).map_err(|error| failed(&path, error))?)
        } else {
            None
        };
        let own = dir.join(KERNEL_FILE);
        let path = if own.exists() {
            own
        } else {
            shared_dir().join(KERNEL_FILE)
        };
        let kernel = if path.exists() {
            Some(KernelDb::open(&path).map_err(|error| failed(&path, error))?)
        } else {
            None
        };
        Ok(Self {
            kernel,
            dir,
            advisories,
            signals,
        })
    }

    fn find(&self, ecosystem: &str) -> Option<&Db> {
        let feed = feed_name(ecosystem)?;
        self.advisories
            .iter()
            .find(|(name, _)| *name == feed)
            .map(|(_, db)| db)
    }

    fn for_ecosystem(&self, ecosystem: &str) -> Result<&Db, String> {
        self.find(ecosystem).ok_or_else(|| {
            let feed = feed_name(ecosystem).unwrap_or(ecosystem);
            format!(
                "no advisory database for {feed} in {}; run `hostscan-db update {feed}` first",
                self.dir.display()
            )
        })
    }
}

/// Passes each question to the database of that distribution.
impl AdvisoryStore for Databases {
    fn name_kind(&self, ecosystem: &str) -> Result<Option<NameKind>, StoreError> {
        self.find(ecosystem)
            .map_or(Ok(None), |db| db.name_kind(ecosystem))
    }

    fn has_record(&self, ecosystem: &str, cve: &str) -> Result<bool, StoreError> {
        self.find(ecosystem)
            .map_or(Ok(false), |db| db.has_record(ecosystem, cve))
    }

    fn lookup(&self, ecosystem: &str, name: &str) -> Result<Vec<Advisory>, StoreError> {
        self.find(ecosystem)
            .map_or(Ok(Vec::new()), |db| db.lookup(ecosystem, name))
    }
}

fn scan(args: &ScanArgs) -> Result<ExitCode, String> {
    if args.with_audit && matches!(args.report.format, Format::Table) {
        return Err("--with-audit needs --format json".to_owned());
    }
    let rules = built_in_rules().map_err(|error| error.to_string())?;
    let databases = Databases::open(args)?;
    let mut exceptions = Exceptions::default();
    let named = |path: &Path| {
        let path = path.display().to_string();
        move |error| format!("{path}: {error}")
    };
    for path in &args.suppress {
        exceptions
            .add_suppressions(&read(path)?)
            .map_err(named(path))?;
    }
    for path in &args.vex {
        exceptions.add_vex(&read(path)?).map_err(named(path))?;
    }
    let root = lock_in(&args.common)?;

    let inventory = hs_inventory::collect(&root).map_err(|error| error.to_string())?;
    if let Some(ecosystem) = &inventory.os.ecosystem {
        // The audit can take half a minute, so notice this before.
        databases.for_ecosystem(ecosystem)?;
    }
    let audit = args.with_audit.then(|| {
        let results = evaluate(&rules, &target(&root, &inventory));
        AuditReport::new(inventory.os.clone(), results)
    });
    let report = assess(inventory, &databases, &exceptions)?;
    let found = report
        .findings
        .iter()
        .any(|f| f.suppressed_by.is_none() && args.report.fail_on.reached_by(f.rating));
    finish(found, report.gaps.is_empty(), |out| {
        match args.report.format {
            Format::Table => render_table(&report, args.all, out),
            Format::Json => match &audit {
                Some(audit) => render_json(
                    &BTreeMap::from([
                        ("audit", serde_json::to_value(audit)?),
                        ("scan", serde_json::to_value(&report)?),
                    ]),
                    out,
                ),
                None => render_json(&report, out),
            },
        }
    })
}

fn assess(
    mut inventory: Inventory,
    databases: &Databases,
    exceptions: &Exceptions,
) -> Result<Report, String> {
    let Some(ecosystem) = inventory.os.ecosystem.clone() else {
        let kernel = inventory.running_kernel.as_ref();
        let mut report = Report::new(inventory.os.clone(), kernel, Database::default());
        report.gaps = inventory.gaps;
        return Ok(report);
    };
    let text = |error: hs_vulndb::DbError| format!("cannot read the database: {error}");
    let db = databases.for_ecosystem(&ecosystem)?;
    let meta = db.meta().map_err(text)?;
    let age_days = age_in_days(meta.checked_at);
    if age_days > MAX_AGE_DAYS {
        inventory.gaps.push(CoverageGap::StaleFeed {
            source: meta.source.clone(),
            age_days,
        });
    }
    if support::has_ended(&ecosystem, today()) {
        inventory.gaps.push(CoverageGap::EolRelease { ecosystem });
    }
    let hidden: BTreeSet<_> = inventory
        .listeners
        .iter()
        .flatten()
        .filter(|listener| listener.is_exposed() && listener.program.is_none())
        .map(|listener| listener.address.port())
        .collect();
    if !hidden.is_empty() {
        let shown: Vec<_> = hidden.iter().take(MAX_PORTS).map(u16::to_string).collect();
        let more = if hidden.len() > MAX_PORTS {
            " and others"
        } else {
            ""
        };
        inventory.gaps.push(CoverageGap::NeedsPrivilege {
            check: format!(
                "seeing which programs listen on ports {}{more}",
                shown.join(", ")
            ),
        });
    }

    let mut result =
        hs_match::match_all(&inventory, databases).map_err(|error| error.to_string())?;
    annotate(&inventory, databases.kernel.as_ref(), &mut result).map_err(text)?;
    let mut database = Database {
        source: meta.source,
        age_days,
        epss: None,
        kev: None,
    };
    match &databases.signals {
        Some(signals) => {
            for finding in &mut result.findings {
                let signal = signals.get(&finding.id).map_err(text)?;
                finding.priority.epss = signal.epss;
                finding.priority.kev_added = signal.kev_added;
            }
            let meta = signals.meta().map_err(text)?;
            let age_days = age_in_days(meta.checked_at);
            if age_days > MAX_AGE_DAYS {
                let source = "KEV and EPSS".to_owned();
                result
                    .gaps
                    .push(CoverageGap::StaleFeed { source, age_days });
            }
            database.epss = Some(meta.epss_version);
            database.kev = Some(meta.kev_version);
        }
        None => result.gaps.push(CoverageGap::NoSignals),
    }
    prioritise(&mut result.findings, &exposure(&inventory));
    let messages = exceptions.apply(&mut result.findings, &inventory.os.codename, today());

    let mut report = Report::new(
        inventory.os.clone(),
        inventory.running_kernel.as_ref(),
        database,
    );
    report.outdated = inventory.outdated;
    if inventory.hidden_processes > 0 {
        report.notes.push(format!(
            "{} processes of other users could not be checked for old files. Run as root to include them.",
            inventory.hidden_processes
        ));
    }
    if let Some(kernel) = inventory.running_kernel {
        if !kernel.live_patches.is_empty() {
            report.notes.push(format!(
                "The running kernel was patched while it runs ({}). Some of its vulnerabilities may be fixed already, although they are listed.",
                kernel.live_patches.join(", ")
            ));
        }
        report.processor_flaws = kernel.processor_flaws;
    }
    report.installed_packages = inventory.packages.len();
    report.assessed_packages = result.assessed_packages;
    report.findings = result.findings;
    report.gaps = result.gaps;
    report.notes.extend(result.notes);
    report.notes.extend(messages);
    if inventory.listeners.is_none() {
        report.notes.push(
            "This is not the live system, so it is not known which programs accept connections."
                .to_owned(),
        );
    }
    let ecosystem = inventory.os.ecosystem.as_deref().unwrap_or_default();
    let source = &report.database.source;
    match hs_match::rebuilt_from(ecosystem) {
        Some(upstream) if databases.find(&upstream).is_none() => report.notes.push(format!(
            "{source} lists only part of the known vulnerabilities. Run `hostscan-db update redhat` to add those that Red Hat knows."
        )),
        None if source == "Alpine" => report.notes.push(
            "Alpine publishes advisories only once there is a fix. Vulnerabilities without a fix are missing here."
                .to_owned(),
        ),
        _ => {}
    }
    if meta.skipped_files > 0 {
        report.notes.push(format!(
            "{} advisories could not be read when the database was built",
            meta.skipped_files
        ));
    }
    Ok(report)
}

/// Works out which kernel vulnerabilities are in code that this kernel has.
fn annotate(
    inventory: &Inventory,
    db: Option<&KernelDb>,
    result: &mut hs_match::Assessment,
) -> Result<(), DbError> {
    let Some((running, package)) = inventory
        .running_kernel
        .as_ref()
        .and_then(|running| Some((running, inventory.packages.get(running.package?)?)))
    else {
        return Ok(());
    };
    let mut findings = result
        .findings
        .iter_mut()
        .filter(|f| f.binaries.contains(&package.name))
        .peekable();
    if findings.peek().is_none() {
        return Ok(());
    }
    let missing = match db {
        None => Some("there is no kernel.db"),
        Some(_) if running.config.is_empty() => Some("its configuration was not found"),
        Some(_) => None,
    };
    if let Some(missing) = missing {
        result.notes.push(format!(
            "It was not checked whether this kernel contains the vulnerable code, because {missing}."
        ));
    }
    let Some(db) = db else { return Ok(()) };
    let kernel = Kernel {
        config: Config::parse(&running.config),
        modules: Modules::parse(&running.modules),
        machine: Kernel::machine(&package.arch),
        version: Version::parse(&running.release),
        close_to_upstream: package.scheme != Scheme::Rpm,
    };
    for finding in findings {
        let files = db.files(&finding.id)?;
        finding.applicability = Some(hs_kernel::assess(&files, &kernel, db.versions()));
    }
    Ok(())
}

fn sbom(args: &SbomArgs) -> Result<ExitCode, String> {
    let root = lock_in(&args.common)?;
    let inventory = hs_inventory::collect(&root).map_err(|error| error.to_string())?;
    if inventory.os.ecosystem.is_none() {
        return Err(format!("{} is not supported", inventory.os.name));
    }
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    finish(false, true, |out| {
        render_sbom(&inventory, &rfc3339(seconds), out)
    })
}

fn target<'a>(root: &'a Root, inventory: &'a Inventory) -> Target<'a> {
    Target {
        root,
        inventory,
        live: root.is_live(),
    }
}

fn audit(args: &AuditArgs) -> Result<ExitCode, String> {
    let rules: Vec<Rule> = match &args.rules {
        Some(path) => parse_rules(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))?,
        None => built_in_rules().map_err(|error| error.to_string())?,
    };
    let root = lock_in(&args.common)?;

    let inventory = hs_inventory::collect(&root).map_err(|error| error.to_string())?;
    let results = evaluate(&rules, &target(&root, &inventory));
    let found = results.iter().any(|result| {
        matches!(result.outcome, Outcome::Fail(_))
            && args.report.fail_on.reached_by(Some(result.severity))
    });
    let complete = !results
        .iter()
        .any(|r| matches!(r.outcome, Outcome::NotAssessed(_)));
    let report = AuditReport::new(inventory.os.clone(), results);
    finish(found, complete, |out| match args.report.format {
        Format::Table => render_audit(&report, out),
        Format::Json => render_json(&report, out),
    })
}
