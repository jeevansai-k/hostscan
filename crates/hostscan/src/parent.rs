//! The parent process. It may run as root, so it does as little as possible.

use std::ffi::OsString;
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::thread;

use hs_audit::suid_task;
use hs_fsroot::Root;
use hs_inventory::{SOCKET_TASK, socket_task};

use crate::cli::Cli;
use crate::{FAILED, WORKER};

/// A report about a very large system has some tens of megabytes.
const MAX_REPORT: u64 = 1 << 30;

pub(crate) fn run(cli: &Cli, args: &[OsString]) -> Result<ExitCode, String> {
    let common = cli.command.common();
    let root = Root::open(&common.root)
        .map_err(|error| format!("cannot open {}: {error}", common.root.display()))?;

    let failed = |error: io::Error| format!("cannot start the worker: {error}");
    let (ours, theirs) = hs_sandbox::channel().map_err(failed)?;
    // This link names the running program, even if it was replaced on disk.
    let mut worker = Command::new("/proc/self/exe")
        .arg(WORKER)
        .args(args)
        .stdin(Stdio::from(theirs))
        .stdout(Stdio::piped())
        .spawn()
        .map_err(failed)?;

    let output = worker.stdout.take().ok_or("the worker has no output")?;
    let reader = thread::spawn(move || {
        let mut report = Vec::new();
        output
            .take(MAX_REPORT)
            .read_to_end(&mut report)
            .map(|_| report)
    });
    let live = root.is_live();
    let task = |task: &str| {
        if live && task == SOCKET_TASK {
            Some(socket_task(&root))
        } else {
            suid_task(&root, task)
        }
    };
    let served = hs_sandbox::serve(&ours, &root, &task);
    // If serving failed, this makes the worker's next request fail too.
    drop(ours);
    let status = worker
        .wait()
        .map_err(|error| format!("the worker is lost: {error}"))?;
    served.map_err(|error| format!("the connection to the worker failed: {error}"))?;
    let report = reader
        .join()
        .map_err(|_| "reading the report failed".to_owned())?
        .map_err(|error| format!("reading the report failed: {error}"))?;

    let code = status.code().and_then(|code| u8::try_from(code).ok());
    match code {
        None => Err(format!("the worker stopped unexpectedly ({status})")),
        // It has explained the problem already.
        Some(FAILED) => Ok(ExitCode::from(FAILED)),
        Some(code @ (0 | 1 | 3)) => {
            write(common.output.as_deref(), &report)?;
            Ok(ExitCode::from(code))
        }
        Some(code) => Err(format!("the worker failed with status {code}")),
    }
}

fn write(path: Option<&Path>, report: &[u8]) -> Result<(), String> {
    let written = match path {
        None => {
            let mut out = io::stdout().lock();
            out.write_all(report).and_then(|()| out.flush())
        }
        // A report lists the weaknesses of this machine. Temporary files are
        // only readable by their owner, and moving one into place also replaces
        // a link that somebody may have planted there.
        Some(path) => {
            let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
            tempfile::NamedTempFile::new_in(dir.unwrap_or(Path::new("."))).and_then(|mut file| {
                file.write_all(report)?;
                file.persist(path).map_err(|error| error.error)?;
                Ok(())
            })
        }
    };
    match written {
        // The reader may stop early, as in `hostscan scan | head`.
        Err(error) if error.kind() != ErrorKind::BrokenPipe => {
            Err(format!("cannot write the report: {error}"))
        }
        _ => Ok(()),
    }
}
