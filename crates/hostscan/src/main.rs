//! Scans a Linux host for known vulnerabilities and unsafe settings, offline.
//!
//! The program runs as two processes. The worker does all the work, locked in a
//! sandbox. The parent starts it, lends it files that only root may read, and
//! passes on its output. See `hs-sandbox`.

mod cli;
mod parent;
mod support;
mod worker;

use std::ffi::OsString;
use std::process::ExitCode;

use clap::Parser;
use cli::Cli;

/// First argument of the worker process.
const WORKER: &str = "__worker";

/// What the desktop app runs as root, after the user gave the password. The rule
/// for the password window names this command.
///
/// Any program of the user can open that window, so the command takes the folder
/// with the databases and nothing else. With the options of `scan`, such a
/// program could have a report written over a system file, or have an error
/// message quote a file that only root may read.
const DESKTOP_CHECK: &str = "desktop-check";

/// Exit status if the scan failed.
const FAILED: u8 = 2;

/// Turns `desktop-check FOLDER` into the scan that it stands for.
fn desktop_check(args: &[OsString]) -> Option<Vec<OsString>> {
    let [program, _, folder] = args else {
        return None;
    };
    // In one piece, so that the folder cannot pass for an option.
    let mut db = OsString::from("--db=");
    db.push(folder);
    let scan = ["scan", "--format=json", "--with-audit"].map(OsString::from);
    Some([std::slice::from_ref(program), &scan, &[db]].concat())
}

fn main() -> ExitCode {
    let mut args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_some_and(|arg| arg == DESKTOP_CHECK) {
        let Some(scan) = desktop_check(&args) else {
            eprintln!("error: {DESKTOP_CHECK} needs one folder");
            return ExitCode::from(FAILED);
        };
        args = scan;
    }
    let is_worker = args.get(1).is_some_and(|arg| arg == WORKER);
    if is_worker {
        args.remove(1);
    }
    let cli = Cli::parse_from(&args);
    let result = if is_worker {
        worker::run(&cli)
    } else {
        parent::run(&cli, args.get(1..).unwrap_or_default())
    };
    result.unwrap_or_else(|error| {
        // It can quote what an attacker wrote.
        eprintln!("error: {}", hs_report::printable(&error));
        ExitCode::from(FAILED)
    })
}
