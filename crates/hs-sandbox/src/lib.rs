//! Runs the parsers without privileges.
//!
//! Package lists and configuration files can be written by an attacker, so the
//! code that parses them is the most exposed part of the scanner. It runs in a
//! worker process that
//!
//! - gives up root,
//! - can read only the files the scanner needs (Landlock),
//! - can make only the system calls it needs, which excludes network access
//!   and starting programs (seccomp).
//!
//! If the scanner was started as root, the parent process opens files for the
//! worker that only root may read. It hands out files from a fixed list only,
//! and never looks at their content.

mod broker;
mod syscalls;

use std::fmt;
use std::io;
use std::os::fd::OwnedFd;

use hs_fsroot::Root;
use landlock::{
    ABI, Access, AccessFs, PathBeneath, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use rustix::fs::OFlags;
use rustix::process::{Gid, Uid};
use rustix::thread::{set_thread_groups, set_thread_res_gid, set_thread_res_uid};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};

pub use broker::{Client, channel, serve};

/// Files and folders the scanner reads, relative to the root of the system.
const READABLE: [&str; 28] = [
    "/boot",
    "/lib/modules",
    "/sys/devices/system/cpu/vulnerabilities",
    "/sys/kernel/livepatch",
    "/etc/crypto-policies",
    "/lib/apk/db",
    "/usr/lib/apk/db",
    "/usr/lib/sysimage/rpm",
    "/usr/share/crypto-policies",
    "/var/lib/rpm",
    "/etc/os-release",
    "/etc/ssh",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/sysctl.conf",
    "/etc/sysctl.d",
    "/etc/systemd/system",
    "/lib/sysctl.d",
    "/lib/systemd/system",
    "/proc",
    "/run/sysctl.d",
    "/run/systemd",
    "/usr/lib/os-release",
    "/usr/lib/sysctl.d",
    "/usr/lib/systemd/system",
    "/usr/local/lib/sysctl.d",
    "/var/lib/apt/lists",
    "/var/lib/dpkg",
];

/// The account `nobody`, which owns no files.
const NOBODY: u32 = 65_534;

/// The worker could not be locked in.
#[derive(Debug)]
pub struct SandboxError(String);

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot set up the sandbox: {}", self.0)
    }
}

impl std::error::Error for SandboxError {}

fn failed(what: &str) -> impl Fn(&dyn fmt::Display) -> SandboxError {
    move |error| SandboxError(format!("{what}: {error}"))
}

/// Locks the calling thread in. There is no way back.
///
/// Call this before reading anything that an attacker could have written, and
/// before starting other threads, which would not be affected. Files that are
/// already open stay usable.
///
/// Returns whether access to files is restricted. Kernels before 5.13 cannot do
/// that, but all other restrictions still apply.
///
/// # Errors
///
/// Returns an error if any other restriction cannot be applied. The caller must
/// not continue in that case.
pub fn enter(root: &Root) -> Result<bool, SandboxError> {
    let restricted = {
        // These have to be opened before giving up root.
        let readable: Vec<OwnedFd> = READABLE
            .iter()
            .filter_map(|path| root.resolve(path, OFlags::PATH).ok())
            .collect();
        drop_root().map_err(|error| failed("giving up root")(&error))?;
        restrict_files(&readable)?
    };
    restrict_system_calls()?;
    Ok(restricted)
}

/// Becomes `nobody`, which also gives up all capabilities.
fn drop_root() -> io::Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let (user, group) = (Uid::from_raw(NOBODY), Gid::from_raw(NOBODY));
    set_thread_groups(&[])?;
    set_thread_res_gid(group, group, group)?;
    set_thread_res_uid(user, user, user)?;
    Ok(())
}

fn restrict_files(readable: &[OwnedFd]) -> Result<bool, SandboxError> {
    let error = failed("Landlock");
    let abi = ABI::V3;
    let mut rules = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(Ruleset::create)
        .map_err(|e| error(&e))?;
    for path in readable {
        let is_dir = hs_fsroot::is_directory(path).map_err(|e| error(&e))?;
        let access = if is_dir {
            AccessFs::ReadFile | AccessFs::ReadDir
        } else {
            AccessFs::ReadFile.into()
        };
        rules = rules
            .add_rule(PathBeneath::new(path, access))
            .map_err(|e| error(&e))?;
    }

    let status = rules.restrict_self().map_err(|e| error(&e))?;
    Ok(status.ruleset != RulesetStatus::NotEnforced)
}

fn restrict_system_calls() -> Result<(), SandboxError> {
    let error = failed("seccomp");
    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e: seccompiler::BackendError| error(&e))?;
    // Everything that is not listed fails with "operation not permitted".
    let denied = SeccompAction::Errno(libc::EPERM.unsigned_abs());
    let allowed = syscalls::allowed()
        .map(|number| (number, Vec::new()))
        .collect();
    let filter = SeccompFilter::new(allowed, denied, SeccompAction::Allow, arch);
    let program: BpfProgram = filter
        .and_then(TryInto::try_into)
        .map_err(|e: seccompiler::BackendError| error(&e))?;
    seccompiler::apply_filter(&program).map_err(|e| error(&e))
}
