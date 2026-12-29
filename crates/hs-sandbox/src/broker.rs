//! Lends the worker files that only root may read.
//!
//! The parent answers one request at a time. It opens files, but never reads
//! them, so that nothing an attacker wrote is processed with privileges.

use std::io::{self, ErrorKind, IoSlice, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use hs_fsroot::{Helper, Root};
use rustix::fs::{MemfdFlags, memfd_create};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, SocketFlags, SocketType, recvmsg, sendmsg, socketpair,
};

/// Files the parent will open.
const FILES: [&str; 13] = [
    "/lib/apk/db/installed",
    "/usr/lib/apk/db/installed",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite-wal",
    "/var/lib/rpm/rpmdb.sqlite",
    "/var/lib/rpm/rpmdb.sqlite-wal",
    "/etc/os-release",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
    "/etc/sysctl.conf",
    "/var/lib/dpkg/diversions",
    "/var/lib/dpkg/status",
    "/proc/mounts",
];

/// Folders whose files the parent will open, but not files in subfolders.
const FOLDERS: [&str; 5] = [
    "/etc/ssh/sshd_config.d",
    "/etc/sudoers.d",
    "/etc/sysctl.d",
    "/var/lib/apt/lists",
    "/var/lib/dpkg/info",
];

const MAX_REQUEST: usize = 4096 + 1;
const OK: u8 = b'+';
const DENIED: u8 = b'-';

/// Whether the parent may open this file for the worker.
fn is_listed(path: &str) -> bool {
    // The kernel checks permissions when this file is opened, not when it is
    // read, so that the worker can read it afterwards.
    let is_maps = path
        .strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/maps"))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|c| c.is_ascii_digit()));
    is_maps
        || FILES.contains(&path)
        || path.rsplit_once('/').is_some_and(|(folder, name)| {
            FOLDERS.contains(&folder) && !name.is_empty() && name != "." && name != ".."
        })
}

/// Creates a connected pair of sockets, one for each process.
///
/// # Errors
///
/// Returns an error if the system is out of resources.
pub fn channel() -> io::Result<(OwnedFd, OwnedFd)> {
    let flags = SocketFlags::CLOEXEC;
    Ok(socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        flags,
        None,
    )?)
}

/// The worker's side.
#[derive(Debug)]
pub struct Client(OwnedFd);

impl Client {
    /// Uses `socket`, one end of [`channel`].
    #[must_use]
    pub fn new(socket: OwnedFd) -> Self {
        Self(socket)
    }

    fn request(&self, kind: u8, text: &str) -> io::Result<OwnedFd> {
        let message = [&[kind], text.as_bytes()].concat();
        if message.len() > MAX_REQUEST {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut none = SendAncillaryBuffer::default();
        // Without NOSIGNAL, a parent that is gone would kill the worker silently.
        sendmsg(
            &self.0,
            &[IoSlice::new(&message)],
            &mut none,
            SendFlags::NOSIGNAL,
        )?;

        let mut status = [0];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let flags = RecvFlags::CMSG_CLOEXEC;
        recvmsg(
            &self.0,
            &mut [IoSliceMut::new(&mut status)],
            &mut control,
            flags,
        )?;
        let file = control.drain().find_map(|message| match message {
            RecvAncillaryMessage::ScmRights(mut files) => files.next(),
            _ => None,
        });
        match (status, file) {
            ([OK], Some(file)) => Ok(file),
            _ => Err(ErrorKind::PermissionDenied.into()),
        }
    }
}

impl Helper for Client {
    fn open(&self, path: &str, directory: bool) -> io::Result<OwnedFd> {
        self.request(if directory { b'D' } else { b'F' }, path)
    }

    fn run(&self, task: &str) -> io::Result<Vec<u8>> {
        let file = self.request(b'T', task)?;
        let mut output = Vec::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            // The position is shared with the parent, so name it explicitly.
            match rustix::io::pread(&file, &mut buffer, output.len() as u64)? {
                0 => return Ok(output),
                count => output.extend_from_slice(buffer.get(..count).unwrap_or_default()),
            }
        }
    }
}

/// The parent's side. Answers requests until the worker closes its end.
///
/// `run` performs a named task and returns its output, or `None` if it does not
/// know the task.
///
/// # Errors
///
/// Returns an error if the connection fails.
pub fn serve(
    socket: &OwnedFd,
    root: &Root,
    run: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> io::Result<()> {
    let mut buffer = [0; MAX_REQUEST];
    loop {
        let mut none = RecvAncillaryBuffer::default();
        let slices = &mut [IoSliceMut::new(&mut buffer)];
        let message = match recvmsg(socket, slices, &mut none, RecvFlags::empty()) {
            Ok(message) => message,
            Err(Errno::INTR) => continue,
            Err(Errno::CONNRESET) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        if message.bytes == 0 {
            return Ok(());
        }
        let request = buffer.get(..message.bytes).unwrap_or_default();
        let file = answer(request, root, run);
        reply(socket, file.as_ref().map(AsFd::as_fd))?;
    }
}

fn answer(request: &[u8], root: &Root, run: &dyn Fn(&str) -> Option<Vec<u8>>) -> Option<OwnedFd> {
    let (kind, text) = request.split_first()?;
    let text = std::str::from_utf8(text).ok()?;
    match kind {
        b'F' if is_listed(text) => root.open_file(text).ok(),
        b'D' if FOLDERS.contains(&text) => root.open_dir(text).ok(),
        b'T' => {
            let output = run(text)?;
            let mut file = std::fs::File::from(memfd_create("task", MemfdFlags::CLOEXEC).ok()?);
            file.write_all(&output).ok()?;
            Some(file.into())
        }
        _ => None,
    }
}

fn reply(socket: &OwnedFd, file: Option<BorrowedFd<'_>>) -> io::Result<()> {
    let files: Vec<_> = file.into_iter().collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let status = if files.is_empty() { DENIED } else { OK };
    if !files.is_empty() && !control.push(SendAncillaryMessage::ScmRights(&files)) {
        return Err(io::Error::other("no space for a file"));
    }
    sendmsg(
        socket,
        &[IoSlice::new(&[status])],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::{fs, thread};

    use super::*;

    #[test]
    fn knows_what_is_listed() {
        for path in [
            "/etc/sudoers",
            "/etc/sudoers.d/90-cloud",
            "/var/lib/dpkg/info/a.list",
            "/proc/1/maps",
        ] {
            assert!(is_listed(path), "{path}");
        }
        for path in [
            "/etc/shadow",
            "/etc/sudoers.d",
            "/etc/sudoers.d/",
            "/etc/sudoers.d/..",
            "/etc/sudoers.d/../shadow",
            "/etc/sudoers.d/sub/file",
            "//etc/sudoers",
            "/proc/1/mem",
            "/proc//maps",
            "/proc/1/../2/maps",
            "/proc/self/maps",
            "etc/sudoers",
            "/etc/ssh/ssh_host_ed25519_key",
            "",
        ] {
            assert!(!is_listed(path), "{path}");
        }
    }

    #[test]
    fn lends_listed_files_only() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc/sudoers.d")).unwrap();
        fs::write(dir.path().join("etc/sudoers"), "content").unwrap();
        fs::write(dir.path().join("etc/shadow"), "secret").unwrap();
        // A link on the list must not lead to something else outside the root.
        std::os::unix::fs::symlink("/etc/hostname", dir.path().join("etc/sudoers.d/link")).unwrap();
        let root = Root::open(dir.path()).unwrap();

        let (ours, theirs) = channel().unwrap();
        let parent = thread::spawn(move || {
            serve(&ours, &root, &|task| {
                (task == "known").then(|| vec![7; 200_000])
            })
        });
        let client = Client::new(theirs);
        let read = |path: &str| -> io::Result<String> {
            let mut text = String::new();
            fs::File::from(client.open(path, false)?).read_to_string(&mut text)?;
            Ok(text)
        };
        assert_eq!(read("/etc/sudoers").unwrap(), "content");
        for path in [
            "/etc/shadow",
            "/etc/sudoers.d/link",
            "/etc/sudoers.d/missing",
        ] {
            assert_eq!(
                read(path).unwrap_err().kind(),
                ErrorKind::PermissionDenied,
                "{path}"
            );
        }
        assert!(client.open("/etc/sudoers.d", true).is_ok());
        assert!(client.open("/etc", true).is_err());
        assert_eq!(client.run("known").unwrap(), vec![7; 200_000]);
        assert!(client.run("unknown").is_err());
        assert!(client.open(&"x".repeat(5000), false).is_err());
        assert!(client.request(b'?', "/etc/sudoers").is_err());

        drop(client);
        parent.join().unwrap().unwrap();
    }
}
