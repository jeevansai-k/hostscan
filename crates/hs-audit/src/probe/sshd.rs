//! The configuration of the SSH server.
//!
//! The first value for an option wins, wherever it is. Blocks that start with
//! `Match` apply to some connections only.

use std::io::ErrorKind;

use hs_fsroot::Root;

use super::{Includes, MIB};
use crate::rule::{Expect, outcome};
use crate::{NoValue, Outcome};

const MAIN: &str = "/etc/ssh/sshd_config";
/// The server has the same limit.
const MAX_DEPTH: usize = 16;

/// A value and where it was found.
struct Setting {
    value: String,
    place: String,
}

struct Search<'a> {
    root: &'a Root,
    key: &'a str,
    /// The first value that applies to every connection.
    global: Option<Setting>,
    /// Values that apply to some connections.
    conditional: Vec<Setting>,
    includes: Includes,
}

pub(crate) fn check(
    root: &Root,
    key: &str,
    default: &str,
    expect: &Expect,
) -> Result<Outcome, NoValue> {
    if root
        .metadata(MAIN)
        .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    {
        return Err(NoValue::NotApplicable(
            "no SSH server is installed".to_owned(),
        ));
    }
    let mut search = Search {
        root,
        key,
        global: None,
        conditional: Vec::new(),
        includes: Includes(0),
    };
    search.file(MAIN, false, 0)?;

    let (value, evidence) = match &search.global {
        Some(setting) => (
            setting.value.as_str(),
            format!("{key} {} ({})", setting.value, setting.place),
        ),
        None => (default, format!("{key} is not set, so {default} applies")),
    };
    let accepted = expect.accepts(value);
    if accepted == Some(true) {
        // Whether such a block ever applies depends on who connects.
        let other = search
            .conditional
            .iter()
            .find(|s| expect.accepts(&s.value) != Some(true));
        if let Some(setting) = other {
            return Err(NoValue::Unknown(format!(
                "{evidence}, but a Match block sets {} for some connections ({})",
                setting.value, setting.place
            )));
        }
    }
    Ok(outcome(accepted, evidence))
}

impl Search<'_> {
    fn file(&mut self, path: &str, mut conditional: bool, depth: usize) -> Result<(), NoValue> {
        if depth > MAX_DEPTH {
            return Err(NoValue::Unknown(format!("{path} is included too deeply")));
        }
        self.includes.count()?;
        let outer = conditional;
        let content = self
            .root
            .read(path, MIB)
            .map_err(|e| NoValue::unreadable(path, &e))?;
        for (number, line) in String::from_utf8_lossy(&content).lines().enumerate() {
            let words = words(line);
            let Some((keyword, arguments)) = words.split_first() else {
                continue;
            };
            let first = arguments.first().map_or("", String::as_str);
            if keyword.eq_ignore_ascii_case("Match") {
                conditional = outer || !first.eq_ignore_ascii_case("all");
            } else if keyword.eq_ignore_ascii_case("Include") {
                for pattern in arguments {
                    self.includes.count()?;
                    for file in self.expand(pattern)? {
                        self.file(&file, conditional, depth + 1)?;
                    }
                }
            } else if keyword.eq_ignore_ascii_case(self.key) {
                let place = format!("{path}:{}", number + 1);
                let setting = Setting {
                    value: first.to_owned(),
                    place,
                };
                if conditional {
                    self.conditional.push(setting);
                } else if self.global.is_none() {
                    self.global = Some(setting);
                }
            }
        }
        Ok(())
    }

    /// The files that match a pattern, in the order the server reads them.
    fn expand(&self, pattern: &str) -> Result<Vec<String>, NoValue> {
        let pattern = if pattern.starts_with('/') {
            pattern.to_owned()
        } else {
            format!("/etc/ssh/{pattern}")
        };
        let (directory, name) = pattern.rsplit_once('/').unwrap_or(("", &pattern));
        if [directory, name]
            .iter()
            .any(|part| part.contains(['[', ']', '\\', '{']))
            || directory.contains(['*', '?'])
        {
            return Err(NoValue::Unknown(format!(
                "the pattern {pattern} is not supported"
            )));
        }
        match self.root.list(directory) {
            Ok(names) => Ok(names
                .iter()
                .filter(|candidate| matches(name, candidate))
                .map(|candidate| format!("{directory}/{candidate}"))
                .collect()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(NoValue::unreadable(directory, &error)),
        }
    }
}

/// Shell pattern with `*` and `?`. As in a shell, `*` skips hidden files.
fn matches(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let (mut pattern, mut name) = (pattern.as_bytes(), name.as_bytes());
    // What follows the last `*`, and the part of the name it was tried on. Only
    // that one ever has to take more, which keeps this fast for any pattern.
    let mut retry: Option<(&[u8], &[u8])> = None;
    loop {
        match (pattern.split_first(), name.split_first()) {
            (Some((b'*', rest)), _) => {
                pattern = rest;
                retry = Some((rest, name));
            }
            (None, None) => return true,
            (Some((c, rest)), Some((n, tail))) if *c == b'?' || c == n => {
                (pattern, name) = (rest, tail);
            }
            _ => {
                let Some((rest, (_, tail))) =
                    retry.and_then(|(rest, tried)| Some((rest, tried.split_first()?)))
                else {
                    return false;
                };
                retry = Some((rest, tail));
                (pattern, name) = (rest, tail);
            }
        }
    }
}

/// Splits a line into words. The first may be followed by `=`. Quotes group
/// words, and `#` starts a comment.
fn words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() && !rest.starts_with('#') {
        let (word, tail) = if let Some(quoted) = rest.strip_prefix('"') {
            quoted.split_once('"').unwrap_or((quoted, ""))
        } else {
            let separator = |c: char| c.is_whitespace() || (c == '=' && words.is_empty());
            rest.find(separator)
                .map_or((rest, ""), |end| rest.split_at(end))
        };
        words.push(word.to_owned());
        rest = tail.trim_start();
        if words.len() == 1 {
            rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
        }
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_words_like_the_server() {
        for (line, expected) in [
            ("PermitRootLogin no", &["PermitRootLogin", "no"][..]),
            ("  Port=22  ", &["Port", "22"]),
            ("Port = 22 # comment", &["Port", "22"]),
            ("Banner \"/a b\" c", &["Banner", "/a b", "c"]),
            ("AcceptEnv A=B", &["AcceptEnv", "A=B"]),
            ("# PermitRootLogin yes", &[]),
            ("Key \"open", &["Key", "open"]),
            ("", &[]),
        ] {
            assert_eq!(words(line), expected, "{line}");
        }
    }

    #[test]
    fn matches_shell_patterns() {
        for (pattern, name, expected) in [
            ("*.conf", "50-cloud.conf", true),
            ("*.conf", ".hidden.conf", false),
            ("*.conf", "x.conf.bak", false),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("*", "", true),
            ("exact", "exact", true),
            ("exact", "exactly", false),
            ("", "a", false),
            ("**a*", "bab", true),
            ("*ab*ab", "abxabab", true),
            ("*ab*abc", "abxabab", false),
            ("a*b?d*", "axbxbcdz", true),
        ] {
            assert_eq!(matches(pattern, name), expected, "{pattern} {name}");
        }
        // Trying every combination would take years.
        assert!(!matches(&("*a".repeat(100) + "b"), &"a".repeat(250)));
    }
}
