//! Probes read one fact about the system.

mod sshd;
mod sudoers;
pub(crate) mod suid;
mod sysctl;

use std::io::ErrorKind;

use hs_fsroot::{Kind, Root};
use hs_types::Protocol;

use crate::rule::{Expect, Probe, outcome, parse_mode};
use crate::{NoValue, Outcome, Target};

const MIB: u64 = 1024 * 1024;

/// Configuration files can include each other. A few real files name a handful,
/// but a hostile set could multiply without end.
struct Includes(usize);

impl Includes {
    const MAX: usize = 1000;

    /// Call this for each file and each instruction to include something.
    fn count(&mut self) -> Result<(), NoValue> {
        self.0 += 1;
        if self.0 > Self::MAX {
            return Err(NoValue::Unknown(
                "the configuration includes too many files".to_owned(),
            ));
        }
        Ok(())
    }
}

impl Probe {
    pub(crate) fn check(&self, expect: &Expect, target: &Target<'_>) -> Result<Outcome, NoValue> {
        let live = |what: &str| {
            if target.live {
                Ok(())
            } else {
                Err(NoValue::NotApplicable(format!(
                    "{what} exist only on a running system"
                )))
            }
        };
        match self {
            Self::Sysctl { key } => {
                live("kernel settings")?;
                sysctl::check(target.root, key, expect)
            }
            Self::SshdOption { key, default } => sshd::check(target.root, key, default, expect),
            Self::FileMode { path, owner } => file_mode(target.root, path, *owner, expect),
            Self::MountOption { path } => {
                live("mounts")?;
                mount_option(target.root, path, expect)
            }
            Self::KernelCmdline { key } => {
                live("boot parameters")?;
                kernel_cmdline(target.root, key, expect)
            }
            Self::ListeningSocket { ports } => {
                live("sockets")?;
                listening_socket(target, ports)
            }
            Self::SuidUnowned { exclude_paths } => suid::check(target, exclude_paths),
            Self::SudoNopasswdAll {} => sudoers::check(target.root),
        }
    }
}

/// For probes that look for problems: a pass if there are none.
fn expect_none(found: &[String], nothing: &str) -> Outcome {
    if found.is_empty() {
        Outcome::Pass(nothing.to_owned())
    } else {
        Outcome::Fail(found.join(", "))
    }
}

fn file_mode(root: &Root, path: &str, owner: u32, expect: &Expect) -> Result<Outcome, NoValue> {
    let metadata = root.metadata(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => NoValue::NotApplicable(format!("{path} does not exist")),
        _ => NoValue::unreadable(path, &error),
    })?;
    if metadata.kind == Kind::Other {
        return Err(NoValue::Unknown(format!("{path} is not a regular file")));
    }
    let Expect::ModeWithin { mode } = expect else {
        return Err(NoValue::Unknown("the rule does not name a mode".to_owned()));
    };
    let allowed = parse_mode(mode).unwrap_or(0);
    let evidence = format!(
        "{path} has mode {:04o} and owner {}",
        metadata.mode, metadata.uid
    );
    Ok(outcome(
        Some(metadata.mode & !allowed == 0 && metadata.uid == owner),
        evidence,
    ))
}

/// One mounted file system.
pub(crate) struct Mount {
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) options: Vec<String>,
}

pub(crate) fn mounts(root: &Root) -> Result<Vec<Mount>, NoValue> {
    const PATH: &str = "/proc/mounts";
    let content = root
        .read(PATH, 16 * MIB)
        .map_err(|e| NoValue::unreadable(PATH, &e))?;
    let text = String::from_utf8_lossy(&content);
    let mount = |line: &str| {
        let mut fields = line.split(' ').skip(1);
        Some(Mount {
            // Special characters are written as octal numbers.
            path: fields
                .next()?
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\134", "\\"),
            kind: fields.next()?.to_owned(),
            options: fields.next()?.split(',').map(str::to_owned).collect(),
        })
    };
    Ok(text.lines().filter_map(mount).collect())
}

fn mount_option(root: &Root, path: &str, expect: &Expect) -> Result<Outcome, NoValue> {
    // A later mount hides an earlier one at the same place.
    let mount = mounts(root)?.into_iter().rfind(|mount| mount.path == path);
    let mount = mount
        .ok_or_else(|| NoValue::NotApplicable(format!("{path} is not a separate file system")))?;
    let Expect::Contains { values } = expect else {
        return Err(NoValue::Unknown(
            "the rule does not name options".to_owned(),
        ));
    };
    let missing: Vec<_> = values
        .iter()
        .filter(|v| !mount.options.contains(v))
        .cloned()
        .collect();
    Ok(if missing.is_empty() {
        Outcome::Pass(format!("{path} is mounted with {}", values.join(", ")))
    } else {
        Outcome::Fail(format!("{path} is mounted without {}", missing.join(", ")))
    })
}

fn kernel_cmdline(root: &Root, key: &str, expect: &Expect) -> Result<Outcome, NoValue> {
    const PATH: &str = "/proc/cmdline";
    let content = root
        .read(PATH, MIB)
        .map_err(|e| NoValue::unreadable(PATH, &e))?;
    let text = String::from_utf8_lossy(&content);
    // The last one wins if a parameter is repeated.
    let value = text.split_ascii_whitespace().rev().find_map(|parameter| {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        (name == key).then_some(value)
    });
    Ok(match value {
        Some(value) => outcome(expect.accepts(value), format!("{key}={value}")),
        None => outcome(expect.accepts(""), format!("{key} is not set")),
    })
}

fn listening_socket(target: &Target<'_>, ports: &[u16]) -> Result<Outcome, NoValue> {
    let listeners = target.inventory.listeners.as_ref();
    let listeners =
        listeners.ok_or_else(|| NoValue::Unknown("sockets were not read".to_owned()))?;
    let found: Vec<_> = listeners
        .iter()
        .filter(|listener| {
            listener.protocol == Protocol::Tcp
                && listener.is_exposed()
                && ports.contains(&listener.address.port())
        })
        .map(|listener| {
            let program = listener.program.as_deref().unwrap_or("unknown program");
            format!("{} ({program})", listener.address)
        })
        .collect();
    Ok(expect_none(
        &found,
        "none of these ports is open to other machines",
    ))
}
