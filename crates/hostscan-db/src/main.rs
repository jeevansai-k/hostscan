//! Downloads and updates the hostscan advisory database.
//!
//! This is a separate program so that the scanner, which may run as root,
//! contains no network code.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use hs_feeds::{
    Feed, Options, SignalFiles, build_kernel, export_bundle, import_bundle, update, update_signals,
};
use hs_inventory::parse_os_release;
use hs_vulndb::{
    Db, KERNEL_FILE, KernelDb, SIGNALS_FILE, SYSTEM_DIR, Signals, feed_name, user_dir,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Directory for the database [default: /var/lib/hostscan for root,
    /// ~/.local/share/hostscan for others]
    #[arg(long, env = "HOSTSCAN_DB", global = true)]
    db: Option<PathBuf>,
    /// Stop when the program that started this one ends. For the desktop app.
    #[arg(long, hide = true)]
    stop_with_parent: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Download advisories. Later runs only fetch what changed.
    Update {
        /// Distributions to update. The first download is about 1 GB for Ubuntu,
        /// 500 MB for Red Hat and 100 MB for Debian. The others are small.
        /// [default: what this system needs. For Rocky Linux and AlmaLinux that
        /// includes Red Hat, which knows more vulnerabilities.]
        distro: Vec<Distro>,
        /// Read this file instead of downloading, for machines without internet
        /// access. It is the `all.zip` file of the distribution from osv.dev,
        /// or for Red Hat the `csaf_vex_….tar.zst` file.
        #[arg(long)]
        dump: Option<PathBuf>,
        /// Rebuild the database from scratch.
        #[arg(long)]
        full: bool,
    },
    /// Download which vulnerabilities are exploited (CISA KEV) and how likely
    /// exploitation is (EPSS). `update` does this too, except with --dump.
    Signals {
        /// Read this file instead: known_exploited_vulnerabilities.json.
        #[arg(long)]
        kev: Option<PathBuf>,
        /// Read this file instead: epss_scores-current.csv.gz.
        #[arg(long)]
        epss: Option<PathBuf>,
    },
    /// Build kernel.db, which tells the scanner whether a kernel contains the
    /// code behind a vulnerability. Packages of hostscan include this file.
    BuildKernel {
        /// The folder `cve/published` from a copy of
        /// <https://git.kernel.org/pub/scm/linux/security/vulns.git>.
        #[arg(long)]
        records: PathBuf,
        /// Archives from kernel.org, such as linux-6.12.tar.gz. Use one for
        /// each long-term version and one for each version that a distribution
        /// uses.
        #[arg(required = true)]
        sources: Vec<PathBuf>,
    },
    /// Copy the databases to a bundle, for machines that do not download them.
    ///
    /// The bundle is a folder. Sign it with `minisign -Sm BUNDLE/manifest.json`.
    Export {
        /// Folder to create.
        bundle: PathBuf,
        /// A number that must rise with each bundle, such as 2026122801.
        #[arg(long)]
        bundle_version: u64,
        /// The bundle is rejected after this many days.
        #[arg(long, default_value_t = 14)]
        valid_days: u32,
    },
    /// Install a bundle, if its signature is right and it is neither expired nor
    /// older than the last one.
    Import {
        /// Folder with the bundle.
        bundle: PathBuf,
        /// Public key of whoever made the bundle, as written by `minisign -G`.
        #[arg(long, default_value = "/etc/hostscan/bundle.pub")]
        key: PathBuf,
    },
    /// Show which advisories are available and how old they are.
    Status,
}

#[derive(Clone, Copy, ValueEnum)]
enum Distro {
    Debian,
    Ubuntu,
    #[value(name = "redhat")]
    RedHat,
    Rocky,
    #[value(name = "almalinux")]
    AlmaLinux,
    Alpine,
}

impl From<Distro> for Feed {
    fn from(distro: Distro) -> Self {
        match distro {
            Distro::Debian => Self::Debian,
            Distro::Ubuntu => Self::Ubuntu,
            Distro::RedHat => Self::RedHat,
            Distro::Rocky => Self::Rocky,
            Distro::AlmaLinux => Self::AlmaLinux,
            Distro::Alpine => Self::Alpine,
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // It can quote what a server sent.
            let harmless = |c: char| c == '\n' || !c.is_control();
            let error: String = error.chars().filter(|c| harmless(*c)).collect();
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

fn signals(dir: &Path, files: &SignalFiles) -> Result<String, String> {
    update_signals(dir, files).map_err(|error| format!("KEV and EPSS: {error}"))
}

/// The feeds that a scan of this system uses.
fn needed_here() -> Result<Vec<Feed>, String> {
    let release = ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|path| std::fs::read(path).ok())
        .ok_or("cannot find out which distribution this is; name one")?;
    let os = parse_os_release(&release).os();
    let feed = os
        .ecosystem
        .as_deref()
        .and_then(|ecosystem| {
            Feed::ALL
                .into_iter()
                .find(|f| feed_name(ecosystem) == feed_name(f.name()))
        })
        .ok_or_else(|| format!("{} is not supported", os.name))?;
    let mut feeds = vec![feed];
    if matches!(feed, Feed::Rocky | Feed::AlmaLinux) {
        feeds.push(Feed::RedHat);
    }
    Ok(feeds)
}

fn run(cli: Cli) -> Result<(), String> {
    if cli.stop_with_parent {
        let signal = Some(rustix::process::Signal::TERM);
        rustix::process::set_parent_process_death_signal(signal)
            .map_err(|error| format!("cannot watch the parent process: {error}"))?;
    }
    let dir = match cli.db {
        Some(dir) => dir,
        None if rustix::process::geteuid().is_root() => SYSTEM_DIR.into(),
        None => user_dir().ok_or("no home directory; use --db")?,
    };
    match cli.command {
        Command::Update { distro, dump, full } => {
            let feeds: Vec<Feed> = if distro.is_empty() {
                needed_here()?
            } else {
                distro.into_iter().map(Feed::from).collect()
            };
            if dump.is_some() && feeds.len() != 1 {
                return Err("--dump needs exactly one distribution".to_owned());
            }
            let offline = dump.is_some();
            let options = Options { dump, full };
            for feed in feeds {
                let summary = update(feed, &dir, &options, &|line| eprintln!("{line}"))
                    .map_err(|error| format!("{}: {error}", feed.name()))?;
                for problem in &summary.problems {
                    eprintln!("warning: skipped {problem:?}");
                }
                println!("{}: {} advisories", feed.name(), summary.advisories);
            }
            if !offline {
                println!("{}", signals(&dir, &SignalFiles::default())?);
            }
            Ok(())
        }
        Command::Signals { kev, epss } => {
            println!("{}", signals(&dir, &SignalFiles { kev, epss })?);
            Ok(())
        }
        Command::Export {
            bundle,
            bundle_version,
            valid_days,
        } => {
            let summary = export_bundle(&dir, &bundle, bundle_version, valid_days)
                .map_err(|error| format!("{}: {error}", bundle.display()))?;
            println!("{summary}");
            println!(
                "Now sign it: minisign -Sm {}",
                bundle.join("manifest.json").display()
            );
            Ok(())
        }
        Command::Import { bundle, key } => {
            let key = std::fs::read_to_string(&key).map_err(|error| {
                format!("cannot read the public key {}: {error}", key.display())
            })?;
            println!(
                "{}",
                import_bundle(&dir, &bundle, &key).map_err(|error| error.to_string())?
            );
            Ok(())
        }
        Command::BuildKernel { records, sources } => {
            println!(
                "{}",
                build_kernel(&dir, &records, &sources).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Command::Status => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            for feed in Feed::ALL {
                let path = dir.join(feed.file_name());
                if !path.exists() {
                    println!("{}: not downloaded", feed.name());
                    continue;
                }
                let show = || {
                    let db = Db::open(&path)?;
                    Ok::<_, hs_vulndb::DbError>((db.meta()?, db.advisory_count()?))
                };
                match show() {
                    Ok((meta, count)) => println!(
                        "{}: {count} advisories, checked {} hours ago, {} unusable files",
                        feed.name(),
                        now.saturating_sub(meta.checked_at) / 3600,
                        meta.skipped_files
                    ),
                    Err(error) => println!("{}: {error}", feed.name()),
                }
            }
            match Signals::open(&dir.join(SIGNALS_FILE)).and_then(|signals| signals.meta()) {
                Ok(meta) => println!(
                    "KEV {} and EPSS {}, checked {} hours ago",
                    meta.kev_version,
                    meta.epss_version,
                    now.saturating_sub(meta.checked_at) / 3600
                ),
                Err(_) => println!("KEV and EPSS: not downloaded"),
            }
            match KernelDb::open(&dir.join(KERNEL_FILE)).and_then(|db| db.summary()) {
                Ok((count, built_at)) => println!(
                    "Kernel: {count} vulnerabilities, built {} days ago",
                    now.saturating_sub(built_at) / 86_400
                ),
                Err(_) => println!("Kernel: not available"),
            }
            Ok(())
        }
    }
}
