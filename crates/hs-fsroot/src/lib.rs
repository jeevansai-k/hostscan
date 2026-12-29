//! File reads confined to a root directory.
//!
//! The scanner may run as root over a file system that somebody else controls,
//! such as a mounted image. Every path is resolved by the kernel inside the
//! root, so a symbolic link cannot lead outside it. Only regular files are
//! read, and never more than the caller allows.

use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{
    CWD, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, open, openat2, readlinkat,
};

/// Opens what the scanner itself may not. See `hs-sandbox`.
pub trait Helper: fmt::Debug + Send + Sync {
    /// Opens a file or directory for reading. `path` is relative to the root.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is not on the helper's list, or cannot be
    /// opened.
    fn open(&self, path: &str, directory: bool) -> io::Result<OwnedFd>;

    /// Runs a named task that needs access to other users' processes, and
    /// returns its output.
    ///
    /// # Errors
    ///
    /// Returns an error if the helper does not know the task or it fails.
    fn run(&self, task: &str) -> io::Result<Vec<u8>>;
}

/// A directory that all paths are resolved against.
#[derive(Debug)]
pub struct Root {
    fd: OwnedFd,
    live: bool,
    helper: Option<Box<dyn Helper>>,
}

/// What is known about a file without opening it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metadata {
    /// Permission bits, including set-user-ID.
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Type of file.
    pub kind: Kind,
    /// Device that holds the file. Changes at mount points.
    pub device: u64,
}

/// Type of file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Anything else, including symbolic links.
    Other,
}

impl Root {
    /// Opens `path` as the root.
    ///
    /// # Errors
    ///
    /// Returns an error if `path` is not a readable directory.
    pub fn open(path: &Path) -> io::Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = open(path, flags, Mode::empty())?;
        let (ours, system) = (
            fstat(&fd)?,
            rustix::fs::statat(CWD, "/", rustix::fs::AtFlags::empty())?,
        );
        let live = ours.st_dev == system.st_dev && ours.st_ino == system.st_ino;
        Ok(Self {
            fd,
            live,
            helper: None,
        })
    }

    /// Asks `helper` whenever access is denied.
    #[must_use]
    pub fn with_helper(mut self, helper: Box<dyn Helper>) -> Self {
        self.helper = Some(helper);
        self
    }

    /// The helper, if there is one.
    #[must_use]
    pub fn helper(&self) -> Option<&dyn Helper> {
        self.helper.as_deref()
    }

    /// Whether this is the root of the running system.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.live
    }

    /// Opens a path inside the root. Links are followed, but cannot leave it.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be opened.
    pub fn resolve(&self, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
        let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        Ok(openat2(
            &self.fd,
            path,
            flags | OFlags::CLOEXEC,
            Mode::empty(),
            resolve,
        )?)
    }

    /// Reads a regular file of at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened, is not a regular file or
    /// is larger than `limit`.
    pub fn read(&self, path: &str, limit: u64) -> io::Result<Vec<u8>> {
        let fd = self
            .open_file(path)
            .or_else(|error| self.ask(error, path, false))?;
        require_regular(&fd)?;

        let mut content = Vec::new();
        // Files in /proc report a size of zero, so the size cannot be trusted.
        File::from(fd)
            .take(limit.saturating_add(1))
            .read_to_end(&mut content)?;
        if content.len() as u64 > limit {
            return Err(io::Error::new(
                ErrorKind::FileTooLarge,
                format!("larger than {limit} bytes"),
            ));
        }
        Ok(content)
    }

    /// Opens a regular file for reading.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened or is not a regular file.
    pub fn open_file(&self, path: &str) -> io::Result<OwnedFd> {
        // Opening a device can have side effects, so look before opening. The
        // second check covers a file that was swapped in between.
        require_regular(&self.resolve(path, OFlags::PATH)?)?;
        let fd = self.resolve(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY)?;
        require_regular(&fd)?;
        Ok(fd)
    }

    /// Opens a directory for listing.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be opened.
    pub fn open_dir(&self, path: &str) -> io::Result<OwnedFd> {
        self.resolve(path, OFlags::RDONLY | OFlags::DIRECTORY)
    }

    fn ask(&self, error: io::Error, path: &str, directory: bool) -> io::Result<OwnedFd> {
        match &self.helper {
            Some(helper) if error.kind() == ErrorKind::PermissionDenied => {
                helper.open(path, directory)
            }
            _ => Err(error),
        }
    }

    /// Looks at a path without following a link in its last part.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be reached.
    pub fn metadata(&self, path: &str) -> io::Result<Metadata> {
        metadata(&self.resolve(path, OFlags::PATH | OFlags::NOFOLLOW)?)
    }

    /// Reads the target of a link. Also works for links in /proc that do not
    /// name a real path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path is not a link or cannot be read.
    pub fn read_link(&self, path: &str) -> io::Result<String> {
        let (dir, name) = path.rsplit_once('/').unwrap_or((".", path));
        let dir = self.resolve(if dir.is_empty() { "/" } else { dir }, OFlags::PATH)?;
        let target = readlinkat(&dir, name, Vec::new())?;
        target
            .into_string()
            .map_err(|_| io::Error::from(ErrorKind::InvalidData))
    }

    /// Calls `visit` with the path and metadata of everything below `path`.
    /// Symbolic links are not followed. `visit` returns whether to enter a
    /// directory. Returns the directories that could not be read.
    pub fn walk(&self, path: &str, visit: &mut dyn FnMut(&str, &Metadata) -> bool) -> Vec<String> {
        let mut unreadable = Vec::new();
        let mut pending = vec![path.trim_end_matches('/').to_owned()];
        while let Some(dir) = pending.pop() {
            let shown = if dir.is_empty() { "/" } else { &dir };
            let fd = self
                .open_dir(shown)
                .or_else(|error| self.ask(error, shown, true));
            let entries = fd.and_then(|fd| Ok((Dir::read_from(&fd)?, fd)));
            let Ok((entries, fd)) = entries else {
                unreadable.push(shown.to_owned());
                continue;
            };
            for entry in entries {
                let Ok(entry) = entry else {
                    unreadable.push(shown.to_owned());
                    break;
                };
                let name = entry.file_name().to_string_lossy();
                if name == "." || name == ".." {
                    continue;
                }
                // Links and devices cannot matter, so save the system call.
                let relevant = [
                    FileType::Directory,
                    FileType::RegularFile,
                    FileType::Unknown,
                ];
                if !relevant.contains(&entry.file_type()) {
                    continue;
                }
                let flags = rustix::fs::AtFlags::SYMLINK_NOFOLLOW;
                let Ok(stat) = rustix::fs::statat(&fd, entry.file_name(), flags) else {
                    continue;
                };
                let path = format!("{dir}/{name}");
                let metadata = Metadata::from(&stat);
                if visit(&path, &metadata) && metadata.kind == Kind::Directory {
                    pending.push(path);
                }
            }
        }
        unreadable
    }

    /// Lists the names in a directory, sorted. Names that are not UTF-8 are skipped.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read.
    pub fn list(&self, path: &str) -> io::Result<Vec<String>> {
        let fd = self
            .open_dir(path)
            .or_else(|error| self.ask(error, path, true))?;
        let mut names = Vec::new();
        // Not `read_from`, which opens the folder again. That would fail for a
        // folder that the helper opened.
        for entry in Dir::new(fd)? {
            if let Ok(name) = entry?.file_name().to_str()
                && name != "."
                && name != ".."
            {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }
}

impl From<&rustix::fs::Stat> for Metadata {
    fn from(stat: &rustix::fs::Stat) -> Self {
        Self {
            mode: stat.st_mode & 0o7777,
            uid: stat.st_uid,
            kind: match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => Kind::File,
                FileType::Directory => Kind::Directory,
                _ => Kind::Other,
            },
            device: stat.st_dev,
        }
    }
}

/// Whether an open file is a directory.
///
/// # Errors
///
/// Returns an error if the file cannot be examined.
pub fn is_directory(fd: &OwnedFd) -> io::Result<bool> {
    Ok(metadata(fd)?.kind == Kind::Directory)
}

fn metadata(fd: &OwnedFd) -> io::Result<Metadata> {
    Ok(Metadata::from(&fstat(fd)?))
}

fn require_regular(fd: &OwnedFd) -> io::Result<()> {
    if FileType::from_raw_mode(fstat(fd)?.st_mode) == FileType::RegularFile {
        Ok(())
    } else {
        Err(io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn root() -> (tempfile::TempDir, Root) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("inside/etc")).unwrap();
        fs::write(dir.path().join("inside/etc/file"), "content").unwrap();
        fs::write(dir.path().join("secret"), "outside").unwrap();
        let root = Root::open(&dir.path().join("inside")).unwrap();
        (dir, root)
    }

    #[test]
    fn reads_files_and_enforces_the_limit() {
        let (_dir, root) = root();
        assert_eq!(root.read("/etc/file", 7).unwrap(), b"content");
        assert_eq!(root.read("etc/file", 100).unwrap(), b"content");
        assert_eq!(
            root.read("/etc/file", 6).unwrap_err().kind(),
            ErrorKind::FileTooLarge
        );
        assert_eq!(
            root.read("/missing", 1).unwrap_err().kind(),
            ErrorKind::NotFound
        );
        assert!(!root.is_live());
    }

    #[test]
    fn links_cannot_leave_the_root() {
        let (dir, root) = root();
        let inside = dir.path().join("inside");
        symlink("../secret", inside.join("relative")).unwrap();
        symlink(dir.path().join("secret"), inside.join("absolute")).unwrap();
        // An absolute link is resolved inside the root, as chroot would do.
        symlink("/etc/file", inside.join("good")).unwrap();

        for path in ["relative", "absolute", "../secret", "/../../secret"] {
            assert_eq!(
                root.read(path, 100).unwrap_err().kind(),
                ErrorKind::NotFound,
                "{path}"
            );
        }
        assert_eq!(root.read("good", 100).unwrap(), b"content");
    }

    #[test]
    fn refuses_anything_but_regular_files() {
        let (dir, root) = root();
        let fifo = dir.path().join("inside/fifo");
        rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        // Without the check this would block forever.
        for path in ["fifo", "etc"] {
            assert_eq!(
                root.read(path, 100).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{path}"
            );
        }
    }

    #[test]
    fn walks_without_following_links() {
        let (dir, root) = root();
        let inside = dir.path().join("inside");
        symlink("/", inside.join("etc/loop")).unwrap();
        fs::create_dir_all(inside.join("skip/deep")).unwrap();
        let mut seen = Vec::new();
        let unreadable = root.walk("/", &mut |path, metadata| {
            seen.push((path.to_owned(), metadata.kind));
            path != "/skip"
        });
        seen.sort_by(|a, b| a.0.cmp(&b.0));
        let expected = [
            ("/etc", Kind::Directory),
            ("/etc/file", Kind::File),
            ("/skip", Kind::Directory),
        ];
        assert_eq!(seen, expected.map(|(path, kind)| (path.to_owned(), kind)));
        assert_eq!(unreadable, [""; 0]);
        assert_eq!(root.walk("/missing", &mut |_, _| true), ["/missing"]);
    }

    #[test]
    fn reads_links_and_metadata() {
        let (dir, root) = root();
        symlink("anything:[1]", dir.path().join("inside/etc/link")).unwrap();
        assert_eq!(root.read_link("/etc/link").unwrap(), "anything:[1]");
        assert!(root.read_link("/etc/file").is_err());
        assert_eq!(root.metadata("/etc/link").unwrap().kind, Kind::Other);
        let mode = fs::Permissions::from_mode(0o4750);
        fs::set_permissions(dir.path().join("inside/etc/file"), mode).unwrap();
        assert_eq!(root.metadata("/etc/file").unwrap().mode, 0o4750);
    }

    #[derive(Debug)]
    struct Fake(std::path::PathBuf);

    impl Helper for Fake {
        fn open(&self, path: &str, _: bool) -> io::Result<OwnedFd> {
            if path == "/locked" {
                Ok(fs::File::open(&self.0)?.into())
            } else {
                Err(ErrorKind::PermissionDenied.into())
            }
        }

        fn run(&self, _: &str) -> io::Result<Vec<u8>> {
            Err(ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn asks_the_helper_only_when_access_is_denied() {
        let (dir, root) = root();
        for name in ["locked", "other"] {
            let path = dir.path().join("inside").join(name);
            fs::write(&path, "x").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }
        if root.read("/locked", 9).is_ok() {
            return; // Running as root, so nothing is denied.
        }
        let root = root.with_helper(Box::new(Fake(dir.path().join("secret"))));
        assert_eq!(root.read("/locked", 9).unwrap(), b"outside");
        assert_eq!(
            root.read("/other", 9).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            root.read("/missing", 9).unwrap_err().kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn lists_directories_and_recognises_the_live_system() {
        let (_dir, root) = root();
        assert_eq!(root.list("/").unwrap(), ["etc"]);
        assert!(Root::open(Path::new("/")).unwrap().is_live());
    }
}
