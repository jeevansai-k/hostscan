//! Set-user-ID files that no package installed.

use std::collections::{BTreeSet, HashSet};

use hs_fsroot::{Kind, Root};
use hs_inventory::find_owners;

use super::{expect_none, mounts};
use crate::{NoValue, Outcome, Target};

/// Task name for the helper, which can see all folders. It is followed by the
/// folders to leave out, one per line.
pub const SUID_TASK: &str = "set-user-id-files";

const SET_USER_ID: u32 = 0o4000;
/// File systems on local disks. Others are skipped: network mounts can be
/// slow, and pseudo file systems hold no programs.
const LOCAL: [&str; 7] = ["bcachefs", "btrfs", "ext2", "ext3", "ext4", "xfs", "zfs"];
/// Longest list in the evidence.
const MAX_SHOWN: usize = 20;

/// What the search found.
#[derive(Debug, Default, PartialEq, Eq)]
struct Search {
    files: BTreeSet<String>,
    unreadable: BTreeSet<String>,
}

pub(crate) fn check(target: &Target<'_>, exclude: &[String]) -> Result<Outcome, NoValue> {
    let search = match target.root.helper() {
        Some(helper) => {
            let task = format!("{SUID_TASK}\n{}", exclude.join("\n"));
            let output = helper
                .run(&task)
                .map_err(|error| NoValue::Unknown(format!("the search failed: {error}")))?;
            Search::parse(&output)
        }
        None => Search::run(target.root, target.live, exclude),
    };

    let paths: HashSet<String> = search.files.iter().cloned().collect();
    let owners = find_owners(target.root, &target.inventory.packages, &paths);
    let mut unowned: Vec<_> = search
        .files
        .into_iter()
        .filter(|path| !owners.contains_key(path))
        .collect();
    if let (true, Some(first)) = (unowned.is_empty(), search.unreadable.first()) {
        return Err(NoValue::Unknown(format!(
            "none found, but {} folders cannot be read without root, such as {first}",
            search.unreadable.len()
        )));
    }
    if unowned.len() > MAX_SHOWN {
        let more = unowned.len() - MAX_SHOWN;
        unowned.truncate(MAX_SHOWN);
        unowned.push(format!("and {more} more"));
    }
    Ok(expect_none(
        &unowned,
        "every set-user-ID file belongs to a package",
    ))
}

/// Runs the helper's side of [`SUID_TASK`]. It looks at names and permissions
/// only. `None` if this is another task.
#[must_use]
pub fn suid_task(root: &Root, task: &str) -> Option<Vec<u8>> {
    let mut lines = task.lines();
    if lines.next() != Some(SUID_TASK) {
        return None;
    }
    let exclude: Vec<String> = lines.map(str::to_owned).collect();
    let search = Search::run(root, root.is_live(), &exclude);
    // A NUL cannot be part of a path, unlike a line break.
    let entry = |kind: char, path: &String| format!("{kind}{path}\0");
    let files = search.files.iter().map(|path| entry('F', path));
    let unreadable = search.unreadable.iter().map(|path| entry('U', path));
    Some(files.chain(unreadable).collect::<String>().into_bytes())
}

impl Search {
    fn parse(output: &[u8]) -> Self {
        let mut search = Self::default();
        for entry in String::from_utf8_lossy(output).split('\0') {
            if let Some(path) = entry.strip_prefix('F') {
                search.files.insert(path.to_owned());
            } else if let Some(path) = entry.strip_prefix('U') {
                search.unreadable.insert(path.to_owned());
            }
        }
        search
    }

    fn run(root: &Root, live: bool, exclude: &[String]) -> Self {
        let device = |path: &str| root.metadata(path).ok().map(|metadata| metadata.device);
        let mut devices: HashSet<u64> = device("/").into_iter().collect();
        if live {
            // The kernel ignores the bit on file systems mounted with `nosuid`.
            let local = mounts(root)
                .unwrap_or_default()
                .into_iter()
                .filter(|mount| {
                    LOCAL.contains(&mount.kind.as_str())
                        && !mount.options.iter().any(|o| o == "nosuid")
                });
            devices.extend(local.filter_map(|mount| device(&mount.path)));
        }
        let mut files = BTreeSet::new();
        let unreadable = root.walk("/", &mut |path, metadata| match metadata.kind {
            Kind::Directory => {
                devices.contains(&metadata.device) && !exclude.iter().any(|e| e == path)
            }
            Kind::File => {
                if metadata.mode & SET_USER_ID != 0 {
                    files.insert(path.to_owned());
                }
                false
            }
            Kind::Other => false,
        });
        Self {
            files,
            unreadable: unreadable.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn the_task_gives_the_same_result() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["odd\nname", "plain", "skip/x"] {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o4755)).unwrap();
        }
        let root = Root::open(dir.path()).unwrap();
        let direct = Search::run(&root, false, &["/skip".to_owned()]);
        assert_eq!(
            direct.files,
            BTreeSet::from(["/odd\nname".to_owned(), "/plain".to_owned()])
        );
        let output = suid_task(&root, &format!("{SUID_TASK}\n/skip")).unwrap();
        assert_eq!(Search::parse(&output), direct);
        assert_eq!(suid_task(&root, "something else"), None);
    }
}
