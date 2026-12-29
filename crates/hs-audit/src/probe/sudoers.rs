//! Users who can run everything as root without a password.

use std::io::ErrorKind;

use hs_fsroot::Root;

use super::{Includes, MIB, expect_none};
use crate::{NoValue, Outcome};

const MAIN: &str = "/etc/sudoers";
const MAX_DEPTH: usize = 16;

pub(crate) fn check(root: &Root) -> Result<Outcome, NoValue> {
    if root
        .metadata(MAIN)
        .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    {
        return Err(NoValue::NotApplicable("sudo is not installed".to_owned()));
    }
    let mut found = Vec::new();
    read(root, MAIN, 0, &mut Includes(0), &mut found)?;
    Ok(expect_none(
        &found,
        "sudo always asks for a password before running arbitrary commands",
    ))
}

fn read(
    root: &Root,
    path: &str,
    depth: usize,
    includes: &mut Includes,
    found: &mut Vec<String>,
) -> Result<(), NoValue> {
    includes.count()?;
    if depth > MAX_DEPTH {
        return Err(NoValue::Unknown(format!("{path} is included too deeply")));
    }
    let content = root
        .read(path, MIB)
        .map_err(|error| NoValue::unreadable(path, &error))?;
    let text = String::from_utf8_lossy(&content);
    // A backslash at the end continues the line.
    let mut pending = String::new();
    for (number, line) in text.lines().enumerate() {
        if let Some(start) = line.strip_suffix('\\') {
            pending.push_str(start);
            continue;
        }
        let line = std::mem::take(&mut pending) + line;
        let line = line.trim();
        let directive = |name: &str| {
            // The old form starts with `#`, although that also starts comments.
            let rest = line.strip_prefix(['@', '#'])?.strip_prefix(name)?;
            rest.starts_with(char::is_whitespace)
                .then(|| rest.trim().trim_matches('"'))
        };
        let absolute = |name: &str| {
            if name.starts_with('/') {
                name.to_owned()
            } else {
                format!("/etc/{name}")
            }
        };
        if let Some(directory) = directive("includedir") {
            includes.count()?;
            let directory = absolute(directory);
            match root.list(&directory) {
                Ok(names) => {
                    // sudo ignores backups and files of package managers.
                    for name in names
                        .iter()
                        .filter(|n| !n.contains('.') && !n.ends_with('~'))
                    {
                        read(
                            root,
                            &format!("{directory}/{name}"),
                            depth + 1,
                            includes,
                            found,
                        )?;
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(NoValue::unreadable(&directory, &error)),
            }
        } else if let Some(file) = directive("include") {
            read(root, &absolute(file), depth + 1, includes, found)?;
        } else if let Some(who) = unrestricted(line) {
            found.push(format!("{who} ({path}:{})", number + 1));
        }
    }
    Ok(())
}

/// Who a line lets run any command without a password, if anyone.
fn unrestricted(line: &str) -> Option<&str> {
    let line = line.split('#').next()?.trim();
    let mut words = line.split_whitespace();
    let first = words.next()?;
    if first.starts_with("Defaults") {
        // Turns off passwords for everybody the line applies to.
        let off = line
            .split([',', ' ', '\t'])
            .any(|option| option == "!authenticate");
        return off.then_some(first);
    }
    if first.ends_with("_Alias") {
        return None;
    }
    let (_, commands) = line.split_once('=')?;
    // A tag applies to the commands after it, until the opposite tag.
    let mut nopasswd = false;
    for command in commands.split(',') {
        let mut rest = command.trim();
        if let Some((_, after)) = rest.strip_prefix('(').and_then(|r| r.split_once(')')) {
            rest = after.trim();
        }
        while let Some((tag, after)) = rest.split_once(':') {
            if tag.is_empty() || !tag.bytes().all(|c| c.is_ascii_uppercase() || c == b'_') {
                break;
            }
            match tag {
                "NOPASSWD" => nopasswd = true,
                "PASSWD" => nopasswd = false,
                _ => {}
            }
            rest = after.trim();
        }
        if nopasswd && rest == "ALL" {
            return Some(first);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_unrestricted_access() {
        for (line, expected) in [
            ("ubuntu ALL=(ALL) NOPASSWD:ALL", Some("ubuntu")),
            ("%admin ALL=(ALL:ALL) NOPASSWD: ALL", Some("%admin")),
            ("a ALL = NOPASSWD: /bin/ls, ALL", Some("a")),
            ("a ALL=(root) SETENV: NOPASSWD: ALL # why", Some("a")),
            ("Defaults !authenticate", Some("Defaults")),
            (
                "Defaults:bob env_reset, !authenticate",
                Some("Defaults:bob"),
            ),
            ("root ALL=(ALL:ALL) ALL", None),
            ("a ALL=NOPASSWD: /usr/bin/apt", None),
            ("a ALL=NOPASSWD: /bin/ls, PASSWD: ALL", None),
            ("Defaults env_reset", None),
            ("Cmnd_Alias X = NOPASSWD: ALL", None),
            ("# a ALL=NOPASSWD: ALL", None),
            ("", None),
        ] {
            assert_eq!(unrestricted(line), expected, "{line}");
        }
    }
}
