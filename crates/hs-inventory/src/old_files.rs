//! Finds programs that still use files from before an update.

use std::collections::{BTreeMap, BTreeSet};

use hs_fsroot::Root;
use hs_types::OutdatedProcess;

use crate::MIB;

/// Where packages install programs and libraries. Programs also delete files
/// of their own on purpose, such as those in `/tmp` and `/dev/shm`.
const INSTALLED: [&str; 6] = ["/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/"];
const DELETED: &str = " (deleted)";

/// Returns the programs, and how many processes were not visible.
pub(crate) fn find(root: &Root) -> (Vec<OutdatedProcess>, usize) {
    let mut found: BTreeMap<String, (Vec<u32>, BTreeSet<String>)> = BTreeMap::new();
    let mut hidden = 0;
    for name in root.list("/proc").unwrap_or_default() {
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(maps) = root.read(&format!("/proc/{pid}/maps"), 16 * MIB) else {
            // It may have ended in the meantime.
            hidden += usize::from(root.metadata(&format!("/proc/{pid}")).is_ok());
            continue;
        };
        if let Some((program, files)) = parse_maps(&maps) {
            let entry = found.entry(program).or_default();
            entry.0.push(pid);
            entry.1.extend(files);
        }
    }
    let outdated = found.into_iter().map(|(program, (mut pids, files))| {
        pids.sort_unstable();
        OutdatedProcess {
            program,
            pids,
            files: files.into_iter().collect(),
        }
    });
    (outdated.collect(), hidden)
}

/// Reads the memory map of a process. Returns its program and the deleted
/// files that it runs code from, if there are any.
#[must_use]
pub fn parse_maps(maps: &[u8]) -> Option<(String, BTreeSet<String>)> {
    let text = String::from_utf8_lossy(maps);
    let mut program = None;
    let mut files = BTreeSet::new();
    for line in text.lines() {
        // Address, permissions, offset, device, inode, and the path if any.
        let mut rest = line;
        let mut permissions = "";
        for column in 0..5 {
            let (field, tail) = rest.split_once(' ').unwrap_or((rest, ""));
            if column == 1 {
                permissions = field;
            }
            rest = tail.trim_start();
        }
        if !rest.starts_with('/') {
            continue;
        }
        let path = rest.strip_suffix(DELETED).unwrap_or(rest);
        // The program itself is at the lowest address.
        program.get_or_insert_with(|| path.to_owned());
        let installed = INSTALLED.iter().any(|folder| path.starts_with(folder));
        if installed && path != rest && permissions.contains('x') {
            files.insert(path.to_owned());
        }
    }
    program
        .filter(|_| !files.is_empty())
        .map(|program| (program, files))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_deleted_code() {
        let maps = "\
55d0-55d1 r--p 00000000 fd:01 1 /usr/sbin/nginx
55d1-55d2 r-xp 00001000 fd:01 1 /usr/sbin/nginx
55d2-55d3 rw-p 00000000 00:00 0 [heap]
7f00-7f01 r--p 00000000 fd:01 2 /usr/lib/libssl.so.3 (deleted)
7f01-7f02 r-xp 00001000 fd:01 2 /usr/lib/libssl.so.3 (deleted)
7f02-7f03 r--p 00000000 fd:01 3 /usr/share/locale/x (deleted)
7f03-7f04 rwxs 00000000 00:01 4 /memfd:jit (deleted)
7f04-7f05 r-xp 00000000 00:01 5 /tmp/a b (deleted)
7f05-7f06 r-xp 00000000 00:00 0
";
        let (program, files) = parse_maps(maps.as_bytes()).unwrap();
        assert_eq!(program, "/usr/sbin/nginx");
        assert_eq!(
            files.into_iter().collect::<Vec<_>>(),
            ["/usr/lib/libssl.so.3"]
        );
    }

    #[test]
    fn a_replaced_program_counts() {
        let maps = "1-2 r-xp 0 fd:01 1                    /usr/bin/a b (deleted)\n";
        let (program, files) = parse_maps(maps.as_bytes()).unwrap();
        assert_eq!(program, "/usr/bin/a b");
        assert!(files.contains("/usr/bin/a b"));
        for harmless in [
            "",
            "\n\n",
            "1-2 r-xp 0 fd:01 1 /usr/bin/a",
            "x",
            " (deleted)",
        ] {
            assert_eq!(parse_maps(harmless.as_bytes()), None);
        }
    }
}
