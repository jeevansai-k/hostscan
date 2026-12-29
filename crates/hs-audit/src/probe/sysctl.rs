//! Kernel settings.

use std::collections::BTreeMap;
use std::io::ErrorKind;

use hs_fsroot::Root;

use super::MIB;
use crate::rule::{Expect, outcome};
use crate::{NoValue, Outcome};

/// A file hides files with the same name in later directories.
const DIRECTORIES: [&str; 5] = [
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
    "/lib/sysctl.d",
];

pub(crate) fn check(root: &Root, key: &str, expect: &Expect) -> Result<Outcome, NoValue> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    let content = root.read(&path, MIB).map_err(|error| match error.kind() {
        ErrorKind::NotFound => NoValue::NotApplicable(format!("this kernel has no {key}")),
        _ => NoValue::unreadable(&path, &error),
    })?;
    let live = String::from_utf8_lossy(&content).trim().to_owned();
    let accepted = expect.accepts(&live);
    let mut evidence = format!("{key} is {live}");

    // The live value may differ from what the next boot will set.
    if let Some((value, file)) = configured(root, key)
        && value != live
    {
        evidence = format!("{evidence}, but {file} sets {value} at the next boot");
        if accepted == Some(true) && expect.accepts(&value) == Some(false) {
            return Ok(Outcome::Fail(evidence));
        }
    }
    Ok(outcome(accepted, evidence))
}

/// The value that will be set at boot, and the file that sets it.
fn configured(root: &Root, key: &str) -> Option<(String, String)> {
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    for directory in DIRECTORIES {
        for name in root.list(directory).unwrap_or_default() {
            if name.ends_with(".conf") {
                files
                    .entry(name.clone())
                    .or_insert_with(|| format!("{directory}/{name}"));
            }
        }
    }
    let mut found = None;
    for path in files.into_values().chain(["/etc/sysctl.conf".to_owned()]) {
        let content = root.read(&path, MIB).unwrap_or_default();
        for line in String::from_utf8_lossy(&content).lines() {
            let line = line.trim().trim_start_matches('-');
            if let Some((name, value)) = line.split_once('=')
                && name.trim().replace('/', ".") == key
            {
                found = Some((value.trim().to_owned(), path.clone()));
            }
        }
    }
    found
}
