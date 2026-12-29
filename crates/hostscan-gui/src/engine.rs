//! Runs the command-line programs, which do all the work.
//!
//! This keeps the window away from the system's files: `hostscan` reads them in
//! its sandbox, and only `hostscan-db` uses the network.

use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

use eframe::egui::Context;

use crate::report::{self, Audit, Report};

/// A report about a very large system has some tens of megabytes.
const MAX_REPORT: u64 = 1 << 30;
/// Only the start of a long error message helps.
const MAX_ERROR: usize = 600;

const SYSTEM_DATA: &str = "/var/lib/hostscan";
const PKEXEC: &str = "/usr/bin/pkexec";
/// The only program that is ever started with administrator rights. The
/// packages install a rule for it, and only root can change it.
const INSTALLED: &str = "/usr/bin/hostscan";

pub(crate) enum Event {
    Scanned(Result<Box<Report>, String>),
    Audited(Result<Audit, String>),
    /// What the download is doing, and how far it is from 0 to 1.
    Progress(String, Option<f32>),
    /// `None` if the user stopped it.
    Updated(Option<Result<(), String>>),
    /// The user closed the password window.
    Declined,
    /// The check with administrator rights failed, so no part of it comes.
    AdminFailed(String),
}

/// Where the security data is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Data {
    Missing,
    /// Belongs to the user, who can update it.
    Own(PathBuf),
    /// Updated for everybody by a system service.
    System,
}

pub(crate) struct Engine {
    ctx: Context,
    sender: Sender<Event>,
    receiver: Receiver<Event>,
    download: Arc<Mutex<Download>>,
}

#[derive(Default)]
struct Download {
    child: Option<Child>,
    /// The user may stop it before the program has even started.
    is_stopped: bool,
}

fn has_databases(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.ends_with(".db") && name != "signals.db" && name != "kernel.db"
        })
    })
}

/// Folder for the user's own data, as `hostscan-db` has it.
fn own_dir() -> Option<PathBuf> {
    std::env::var_os("HOSTSCAN_DB")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".local/share/hostscan")))
}

pub(crate) fn data() -> Data {
    match own_dir() {
        Some(dir) if has_databases(&dir) => Data::Own(dir),
        _ if has_databases(Path::new(SYSTEM_DATA)) => Data::System,
        _ => Data::Missing,
    }
}

/// Finds one of our programs next to this one, or else in the usual folder.
fn tool(name: &str) -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|program| Some(program.parent()?.join(name)))
        .filter(|path| path.exists())
        .unwrap_or_else(|| Path::new("/usr/bin").join(name))
}

/// Whether a check with administrator rights is possible. An AppImage cannot
/// offer it: root would run a file that the user, or any of their programs,
/// can replace.
pub(crate) fn can_use_admin() -> bool {
    let is_from_package = tool("hostscan") == Path::new(INSTALLED)
        && fs::metadata(INSTALLED).is_ok_and(|file| file.uid() == 0 && file.mode() & 0o022 == 0);
    is_from_package && Path::new(PKEXEC).exists()
}

/// The size of the first download, in words that stay on one line. `None` if
/// there is no data for this distribution.
pub(crate) fn download_size() -> Option<&'static str> {
    size_for(&fs::read_to_string("/etc/os-release").unwrap_or_default())
}

fn size_for(release: &str) -> Option<&'static str> {
    let field = |key: &str| {
        release
            .lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or_default()
            .trim_matches('"')
    };
    match field("ID") {
        "ubuntu" => Some("1\u{a0}GB"),
        "debian" => Some("100\u{a0}MB"),
        "rhel" | "rocky" | "almalinux" => Some("500\u{a0}MB"),
        "alpine" => Some("15\u{a0}MB"),
        // Such as Pop!_OS and Linux Mint.
        _ if !field("UBUNTU_CODENAME").is_empty() => Some("1\u{a0}GB"),
        _ => None,
    }
}

fn message(stderr: &[u8], fallback: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let error = text
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("error: "))
        .or_else(|| text.lines().rev().find(|line| !line.trim().is_empty()))
        .unwrap_or(fallback);
    error
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_ERROR)
        .collect()
}

/// Status, output and error output of a command.
type Finished = (Option<i32>, Vec<u8>, Vec<u8>);

/// Runs a command to its end.
fn output(command: &mut Command) -> Result<Finished, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let failed = |error: io::Error| format!("{program} could not be started: {error}");
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    let errors = child.stderr.take();
    let reader = thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(errors) = errors {
            let _ = errors.take(1 << 20).read_to_end(&mut text);
        }
        text
    });
    let mut report = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(MAX_REPORT)
            .read_to_end(&mut report)
            .map_err(failed)?;
    }
    let status = child.wait().map_err(failed)?;
    Ok((status.code(), report, reader.join().unwrap_or_default()))
}

/// Runs one of the reports. The statuses 0, 1 and 3 all come with a report.
fn json(command: &mut Command) -> Result<serde_json::Value, String> {
    match output(command)? {
        (Some(0 | 1 | 3), report, _) => report::parse(&report),
        (_, _, errors) => Err(message(&errors, "The check stopped unexpectedly.")),
    }
}

/// Turns a line of `hostscan-db` into words for the progress display.
fn progress(line: &str) -> (Option<String>, Option<f32>) {
    let line = line.trim();
    if let Some(percent) = line.strip_suffix('%').and_then(|n| n.parse::<f32>().ok()) {
        return (None, Some((percent / 100.0).clamp(0.0, 1.0)));
    }
    if let Some(size) = line.strip_prefix("downloading ") {
        return (Some(format!("Downloading {size}")), Some(0.0));
    }
    let text: String = line.chars().filter(|c| !c.is_control()).take(120).collect();
    ((!text.is_empty()).then_some(text), None)
}

impl Engine {
    pub(crate) fn new(ctx: Context) -> Self {
        let (sender, receiver) = channel();
        Self {
            ctx,
            sender,
            receiver,
            download: Arc::default(),
        }
    }

    pub(crate) fn ctx(&self) -> &Context {
        &self.ctx
    }

    pub(crate) fn events(&self) -> Vec<Event> {
        self.receiver.try_iter().collect()
    }

    fn start(&self, work: impl FnOnce(&dyn Fn(Event)) + Send + 'static) {
        let (sender, ctx) = (self.sender.clone(), self.ctx.clone());
        thread::spawn(move || {
            work(&|event| {
                // The window may be closed already.
                let _ = sender.send(event);
                ctx.request_repaint();
            });
        });
    }

    fn folder(data: &Data) -> &Path {
        match data {
            Data::Own(dir) => dir,
            _ => Path::new(SYSTEM_DATA),
        }
    }

    /// Checks packages and settings, each in its own process, because the
    /// settings take longer.
    pub(crate) fn check(&self, data: &Data) {
        let mut scan = Command::new(tool("hostscan"));
        scan.args(["scan", "--format", "json", "--db"])
            .arg(Self::folder(data));
        self.start(move |send| {
            let report = json(&mut scan).and_then(report::report);
            send(Event::Scanned(report.map(Box::new)));
        });
        self.start(|send| {
            let mut audit = Command::new(tool("hostscan"));
            let audit = json(audit.args(["audit", "--format", "json"]));
            send(Event::Audited(audit.and_then(report::audit)));
        });
    }

    /// Checks everything with administrator rights, after asking for the
    /// password once.
    pub(crate) fn check_as_admin(&self, data: &Data) {
        let mut command = Command::new(PKEXEC);
        // The rule for the password window allows this command only.
        command
            .args([INSTALLED, "desktop-check"])
            .arg(Self::folder(data));
        self.start(move |send| {
            let result = output(&mut command).and_then(|(status, report, errors)| match status {
                Some(0 | 1 | 3) => report::parse(&report).map(Some),
                // Declined, or no permission.
                Some(126 | 127) => Ok(None),
                _ => Err(message(&errors, "The check stopped unexpectedly.")),
            });
            match result {
                Ok(None) => send(Event::Declined),
                Ok(Some(mut both)) => {
                    let mut part = |name: &str| {
                        both.get_mut(name)
                            .map(serde_json::Value::take)
                            .unwrap_or_default()
                    };
                    let (scan, audit) = (part("scan"), part("audit"));
                    send(Event::Scanned(report::report(scan).map(Box::new)));
                    send(Event::Audited(report::audit(audit)));
                }
                Err(error) => send(Event::AdminFailed(error)),
            }
        });
    }

    /// Downloads new security data into the user's own folder.
    pub(crate) fn update(&self) {
        let slot = Arc::clone(&self.download);
        lock(&slot).is_stopped = false;
        self.start(move |send| send(Event::Updated(download(&slot, send))));
    }

    /// Stops the download. What is there already stays as it was.
    pub(crate) fn stop_update(&self) {
        let child = {
            let mut download = lock(&self.download);
            download.is_stopped = true;
            download.child.take()
        };
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn lock(download: &Mutex<Download>) -> MutexGuard<'_, Download> {
    download.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `None` means that the user stopped it, which empties `slot`.
fn download(slot: &Mutex<Download>, send: &dyn Fn(Event)) -> Option<Result<(), String>> {
    let Some(dir) = own_dir() else {
        return Some(Err("There is no home folder for the data.".to_owned()));
    };
    let mut state = lock(slot);
    if state.is_stopped {
        return None;
    }
    let child = Command::new(tool("hostscan-db"))
        // Even if the window is killed, nobody wants this to go on unseen.
        .arg("--stop-with-parent")
        .arg("--db")
        .arg(dir)
        .arg("update")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => return Some(Err(format!("The download could not be started: {error}"))),
    };
    let stderr = child.stderr.take();
    state.child = Some(child);
    drop(state);

    let mut log = Vec::new();
    let mut text = "Connecting".to_owned();
    for line in stderr
        .into_iter()
        .flat_map(|s| BufReader::new(s).lines())
        .map_while(Result::ok)
    {
        let (new, fraction) = progress(&line);
        if let Some(new) = new {
            text = new;
        }
        send(Event::Progress(text.clone(), fraction));
        log.extend_from_slice(line.as_bytes());
        log.push(b'\n');
    }
    let mut child = lock(slot).child.take()?;
    match child.wait() {
        Ok(status) if status.success() => Some(Ok(())),
        Ok(_) => Some(Err(message(&log, "The download stopped unexpectedly."))),
        Err(error) => Some(Err(format!("The download failed: {error}"))),
    }
}

/// The download must not outlive the window.
impl Drop for Engine {
    fn drop(&mut self) {
        self.stop_update();
    }
}

/// Opens a web page in the user's browser.
pub(crate) fn open_page(url: String) {
    thread::spawn(move || {
        let _ = Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_distributions() {
        assert_eq!(
            size_for("ID=\"rocky\"\nVERSION_ID=\"9.3\"\n"),
            Some("500\u{a0}MB")
        );
        assert_eq!(
            size_for("ID=pop\nUBUNTU_CODENAME=noble\n"),
            Some("1\u{a0}GB")
        );
        assert_eq!(size_for("NAME=Fedora\nID=fedora\n"), None);
        assert_eq!(size_for(""), None);
    }

    #[test]
    fn understands_progress() {
        assert_eq!(
            progress("downloading 499 MB"),
            (Some("Downloading 499 MB".into()), Some(0.0))
        );
        assert_eq!(progress("  30%"), (None, Some(0.3)));
        assert_eq!(
            progress("Ubuntu: 3 files"),
            (Some("Ubuntu: 3 files".into()), None)
        );
        assert_eq!(progress(""), (None, None));
    }

    #[test]
    fn shows_the_error_only() {
        let text = b"warning: old kernel\nerror: no advisory database\n";
        assert_eq!(message(text, "x"), "no advisory database");
        assert_eq!(message(b"odd\n\n", "x"), "odd");
        assert_eq!(message(b"", "x"), "x");
    }

    #[test]
    fn a_missing_program_is_explained() {
        let error = json(&mut Command::new("/nowhere/hostscan")).unwrap_err();
        assert!(
            error.contains("/nowhere/hostscan could not be started"),
            "{error}"
        );
        assert!(json(Command::new("sh").args(["-c", "echo '{}'; exit 3"])).is_ok());
        let error = json(Command::new("sh").args(["-c", "echo 'error: why' >&2; exit 2"]));
        assert_eq!(error.unwrap_err(), "why");
    }
}
