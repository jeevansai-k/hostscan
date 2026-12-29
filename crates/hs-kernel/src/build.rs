//! Reads the build files (Makefiles) of the kernel source.
//!
//! They are programs, and this is not a full interpreter. All branches of a
//! condition are followed, so that a file can have too many ways to be built,
//! but not too few. What is not understood leads to no way at all, which means
//! "unknown".

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// More ways than this are not worth following.
const MAX_WAYS: usize = 64;
const MAX_DEPTH: usize = 24;

/// Stands for a condition that is not a plain option. No configuration sets it.
pub(crate) const UNCLEAR: &str = "?";

/// One way in which a source file becomes part of the kernel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Way {
    /// Options that must all be on, without the `CONFIG_` prefix.
    pub options: BTreeSet<String>,
    /// Module that contains the file if one of the options is `m`.
    pub module: String,
}

/// Line of a build file: under `option`, `target` includes `parts`.
#[derive(Debug)]
struct Rule {
    /// `None` if it always applies.
    option: Option<String>,
    parts: Vec<String>,
}

/// All build files of one kernel version.
#[derive(Debug, Default)]
pub struct BuildFiles {
    /// For each folder, what it adds to the kernel directly.
    folders: HashMap<String, Vec<Rule>>,
    /// For each object made of several, its parts. Keys are paths without `.o`.
    composites: HashMap<String, Vec<Rule>>,
    /// Folders that a file named `Kbuild` describes, which outranks `Makefile`.
    has_kbuild: BTreeSet<String>,
    /// For each object, the folder rules and composites that mention it.
    parents: BTreeMap<String, BTreeSet<Parent>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Parent {
    option: Option<String>,
    /// Composite that includes the object, or `None` if it is a module or
    /// built-in object itself.
    composite: Option<String>,
    /// Folder whose build file says so.
    folder: String,
}

impl BuildFiles {
    /// Adds a build file. `path` is relative to the top of the source.
    pub fn add(&mut self, path: &str, content: &str) {
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        match name {
            // Here both files count.
            _ if is_top(folder) && ["Kbuild", "Makefile"].contains(&name) => {}
            "Kbuild" => {
                self.has_kbuild.insert(folder.to_owned());
                self.folders.remove(folder);
                let prefix = join(folder, "");
                self.composites.retain(|target, _| {
                    !target
                        .strip_prefix(&prefix)
                        .is_some_and(|rest| !rest.contains('/'))
                });
            }
            "Makefile" if !self.has_kbuild.contains(folder) => {}

            _ => return,
        }
        for line in logical_lines(content) {
            let Some((name, value)) = assignment(&line) else {
                continue;
            };
            // Other variables can hold objects too. As nothing leads from them to
            // the top, those objects end up as unknown.
            let (target, option) = split_name(name).unwrap_or((name, None));
            if ["targets", "clean-files"].contains(&target) {
                continue;
            }
            let rule = Rule {
                option,
                parts: value.split_whitespace().map(str::to_owned).collect(),
            };
            // Architectures use these names for folders.
            if [
                "obj", "lib", "core", "drivers", "libs", "net", "virt", "head",
            ]
            .contains(&target)
            {
                self.folders
                    .entry(folder.to_owned())
                    .or_default()
                    .push(rule);
            } else {
                self.composites
                    .entry(join(folder, target))
                    .or_default()
                    .push(rule);
            }
        }
    }

    /// Call this after adding all files.
    pub fn finish(&mut self) {
        let mut parents: BTreeMap<String, BTreeSet<Parent>> = BTreeMap::new();
        let mut add = |folder: &str, composite: Option<&String>, rule: &Rule| {
            for part in &rule.parts {
                // Folders end with a slash, objects with `.o`.
                let part = part
                    .strip_suffix(".o")
                    .or_else(|| part.strip_suffix('/').map(|_| part.as_str()));
                let Some(part) = part.filter(|part| !part.contains('$')) else {
                    continue;
                };
                let from_top = part.starts_with("arch/") && folder.starts_with("arch/");
                let object = if from_top {
                    part.to_owned()
                } else {
                    join(folder, part)
                };
                parents
                    .entry(normalise(&object))
                    .or_default()
                    .insert(Parent {
                        option: rule.option.clone(),
                        composite: composite.cloned(),
                        folder: folder.to_owned(),
                    });
            }
        };
        for (folder, rules) in &self.folders {
            for rule in rules {
                add(folder, None, rule);
            }
        }
        for (target, rules) in &self.composites {
            let folder = target.rsplit_once('/').map_or("", |(folder, _)| folder);
            for rule in rules {
                add(folder, Some(target), rule);
            }
        }
        self.parents = parents;
    }

    /// All ways to build a source file. Empty if that is unclear.
    #[must_use]
    pub fn ways(&self, source: &str) -> Vec<Way> {
        let Some((object, extension)) = source.rsplit_once('.') else {
            return Vec::new();
        };
        if !["c", "S", "rs"].contains(&extension) {
            return Vec::new();
        }
        let mut found = BTreeSet::new();
        let complete = self.follow(object, &BTreeSet::new(), None, 0, &mut found);
        if complete && found.len() <= MAX_WAYS {
            found.into_iter().collect()
        } else {
            Vec::new()
        }
    }

    /// Follows an object up to the top of the source. Returns whether all paths
    /// could be followed.
    fn follow(
        &self,
        object: &str,
        options: &BTreeSet<String>,
        module: Option<&str>,
        depth: usize,
        found: &mut BTreeSet<Way>,
    ) -> bool {
        if depth > MAX_DEPTH || found.len() > MAX_WAYS {
            return false;
        }
        // The top folder, and the folders that the top-level Makefile adds.
        if object.strip_suffix('/').is_some_and(is_top) || object.is_empty() {
            found.insert(Way {
                options: options.clone(),
                module: module.unwrap_or_default().to_owned(),
            });
            return true;
        }
        let Some(parents) = self.parents.get(object) else {
            return false;
        };
        parents.iter().all(|parent| {
            let mut options = options.clone();
            options.extend(parent.option.clone());
            match &parent.composite {
                // A target without any rule of its own can be a variable that
                // another line uses, which is not followed.
                Some(composite) => self.follow(composite, &options, module, depth + 1, found),
                None => {
                    let module = module.or((!object.ends_with('/')).then_some(object));
                    let folder = if parent.folder.is_empty() {
                        String::new()
                    } else {
                        parent.folder.clone() + "/"
                    };
                    self.follow(&folder, &options, module, depth + 1, found)
                }
            }
        })
    }
}

/// The top of the source, or of one architecture.
fn is_top(folder: &str) -> bool {
    folder.is_empty()
        || folder
            .strip_prefix("arch/")
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.to_owned()
    } else {
        format!("{folder}/{name}")
    }
}

/// Resolves `.` and `..`, and keeps a slash at the end.
fn normalise(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
    {
        if part == ".." {
            parts.pop();
        } else {
            parts.push(part);
        }
    }
    parts.join("/") + if path.ends_with('/') { "/" } else { "" }
}

/// Lines without comments. A backslash at the end continues a line.
fn logical_lines(content: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending = String::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or_default().trim_end();
        if let Some(start) = line.strip_suffix('\\') {
            pending.push_str(start);
            pending.push(' ');
        } else {
            lines.push(std::mem::take(&mut pending) + line);
        }
    }
    lines
}

/// Splits `name += value` and similar. Commands start with a tab.
fn assignment(line: &str) -> Option<(&str, &str)> {
    if line.starts_with('\t') {
        return None;
    }
    let (name, value) = line.split_once('=')?;
    let name = name.trim_end_matches(['+', ':', '?']).trim();
    // Spaces are fine inside `$(...)`, but not in commands such as `export a`.
    let plain = name.split("$(").next().unwrap_or_default();
    (!name.is_empty() && !plain.contains(char::is_whitespace)).then_some((name, value))
}

/// Splits `foo-$(CONFIG_BAR)` into the target and the option.
fn split_name(name: &str) -> Option<(&str, Option<String>)> {
    if let Some((target, condition)) = name.split_once("-$(") {
        let option = condition
            .strip_suffix(')')
            .and_then(|c| c.strip_prefix("CONFIG_"))
            // `$(CONFIG_X:m=y)` replaces the value only.
            .map(|c| c.split(':').next().unwrap_or(c))
            .filter(|c| c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        return Some((target, Some(option.unwrap_or(UNCLEAR).to_owned())));
    }
    if name.contains('$') {
        return None;
    }
    let (target, kind) = name.rsplit_once('-')?;
    ["y", "m", "objs"].contains(&kind).then_some((target, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> BuildFiles {
        let mut files = BuildFiles::default();
        for (path, content) in [
            (
                "Kbuild",
                "obj-y += fs/ net/ arch/$(SRCARCH)/\nobj-$(CONFIG_BLOCK) += block/ # why\n",
            ),
            (
                "fs/Makefile",
                "obj-y := open.o\nobj-$(CONFIG_SMB_SERVER) += smb/server/\nobj-$(CONFIG_EXT4_FS) += ext4/\n",
            ),
            (
                "fs/smb/server/Makefile",
                "obj-$(CONFIG_SMB_SERVER) += ksmbd.o\nksmbd-y := unicode.o \\\n\tauth.o vfs.o\nksmbd-$(CONFIG_SMB_SERVER_SMBDIRECT) += transport_rdma.o\n",
            ),
            (
                "fs/ext4/Makefile",
                "obj-$(CONFIG_EXT4_FS) += ext4.o\next4-objs := inode.o\next4-inode-test-objs += inode-test.o\nobj-$(CONFIG_EXT4_KUNIT_TESTS) += ext4-inode-test.o\n",
            ),
            (
                "net/Makefile",
                "obj-$(CONFIG_A) += shared.o\nobj-$(CONFIG_B) += shared.o\nifeq ($(CONFIG_C),y)\nobj-y += conditional.o\nendif\nobj-$(subst m,y,$(CONFIG_D)) += odd.o\nobj-y += $(names)\nhelpers := unused.o\n\tobj-y += command.o\n",
            ),
        ] {
            files.add(path, content);
        }
        files.finish();
        files
    }

    fn ways(source: &str) -> Vec<String> {
        let text =
            |way: Way| way.options.into_iter().collect::<Vec<_>>().join("+") + " " + &way.module;
        files().ways(source).into_iter().map(text).collect()
    }

    #[test]
    fn follows_folders_and_composites() {
        assert_eq!(ways("fs/open.c"), [" fs/open"]);
        assert_eq!(
            ways("fs/smb/server/auth.c"),
            ["SMB_SERVER fs/smb/server/ksmbd"]
        );
        assert_eq!(
            ways("fs/smb/server/transport_rdma.c"),
            ["SMB_SERVER+SMB_SERVER_SMBDIRECT fs/smb/server/ksmbd"]
        );
        assert_eq!(ways("fs/ext4/inode.c"), ["EXT4_FS fs/ext4/ext4"]);
    }

    #[test]
    fn keeps_every_way() {
        assert_eq!(ways("net/shared.c"), ["A net/shared", "B net/shared"]);
        // The condition is ignored, which can only make a file more present.
        assert_eq!(ways("net/conditional.c"), [" net/conditional"]);
        assert_eq!(ways("net/odd.c"), ["? net/odd"]);
    }

    #[test]
    fn admits_what_it_does_not_know() {
        for source in [
            "net/missing.c",
            "net/unused.c",
            "net/command.c",
            "include/linux/fs.h",
            "block/x.c",
            "README",
            "nowhere/x.c",
        ] {
            assert_eq!(ways(source), [""; 0], "{source}");
        }
    }

    #[test]
    fn kbuild_outranks_makefile() {
        for order in [["Kbuild", "Makefile"], ["Makefile", "Kbuild"]] {
            let mut files = BuildFiles::default();
            files.add("Kbuild", "obj-y += d/");
            for name in order {
                let option = if name == "Kbuild" { "RIGHT" } else { "WRONG" };
                files.add(
                    &format!("d/{name}"),
                    &format!("obj-$(CONFIG_{option}) += a.o"),
                );
            }
            files.finish();
            let ways = files.ways("d/a.c");
            assert_eq!(ways.len(), 1);
            assert!(ways[0].options.contains("RIGHT"));
        }
    }
}
