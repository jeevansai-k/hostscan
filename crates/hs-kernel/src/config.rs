//! The configuration of an installed kernel, and what it means for a source
//! file.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use hs_types::Applicability;

use crate::Way;
use crate::build::UNCLEAR;

/// Value of a build option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    BuiltIn,
    Module,
    Off,
}

/// Options of a kernel, from a file such as `/boot/config-6.8.0-31-generic`.
#[derive(Debug, Default)]
pub struct Config(HashMap<String, Value>);

impl Config {
    /// Reads a configuration file.
    #[must_use]
    pub fn parse(content: &[u8]) -> Self {
        let text = String::from_utf8_lossy(content);
        let options = text.lines().filter_map(|line| {
            if let Some(rest) = line.strip_prefix("# CONFIG_") {
                return Some((rest.strip_suffix(" is not set")?.to_owned(), Value::Off));
            }
            let (name, value) = line.strip_prefix("CONFIG_")?.split_once('=')?;
            Some((
                name.to_owned(),
                if value == "m" {
                    Value::Module
                } else {
                    Value::BuiltIn
                },
            ))
        });
        Self(options.collect())
    }

    /// Value of an option, or `None` if that is unclear.
    ///
    /// The file does not mention options whose requirements are not met. If the
    /// option is known to exist in this kernel version, that means it is off.
    /// If not, this version may have another name for it.
    fn value(&self, option: &str, exists: bool) -> Option<Value> {
        let missing = (exists && option != UNCLEAR).then_some(Value::Off);
        self.0.get(option).copied().or(missing)
    }

    /// Whether the file held any options.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Loaded modules, from `/proc/modules`.
#[derive(Debug, Default)]
pub struct Modules(HashSet<String>);

impl Modules {
    /// Reads the list.
    #[must_use]
    pub fn parse(content: &[u8]) -> Self {
        let text = String::from_utf8_lossy(content);
        Self(
            text.lines()
                .filter_map(|line| line.split(' ').next())
                .map(str::to_owned)
                .collect(),
        )
    }

    fn contains(&self, module: &str) -> bool {
        // File names can have hyphens, module names cannot.
        let name = module
            .rsplit('/')
            .next()
            .unwrap_or(module)
            .replace('-', "_");
        self.0.contains(&name)
    }
}

/// Kernel version without the last part, such as 6.12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32);

impl Version {
    /// Reads the start of a release such as `6.8.0-31-generic`.
    #[must_use]
    pub fn parse(release: &str) -> Option<Self> {
        let (major, rest) = release.split_once('.')?;
        let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
        Some(Self(major.parse().ok()?, minor.parse().ok()?))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0, self.1)
    }
}

/// A source file, and how it becomes part of a kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// Path from the top of the source.
    pub path: String,
    /// All ways to build it, each with the kernel versions that do so. Only the
    /// versions that were looked at count.
    pub ways: Vec<(Way, Vec<Version>)>,
}

/// An installed kernel.
#[derive(Debug, Default)]
pub struct Kernel {
    /// Its build options.
    pub config: Config,
    /// Modules that are loaded now.
    pub modules: Modules,
    /// Architecture as the kernel source names it, such as `x86`, if known.
    pub machine: Option<&'static str>,
    /// Its version.
    pub version: Option<Version>,
    /// Whether its source is close to that version. Red Hat keeps the version
    /// number for years while it adds code from newer kernels.
    pub close_to_upstream: bool,
}

impl Kernel {
    /// Name of the source folder for an architecture as packages name it.
    #[must_use]
    pub fn machine(arch: &str) -> Option<&'static str> {
        Some(match arch {
            "amd64" | "x86_64" | "i386" | "i686" | "x86" => "x86",
            "arm64" | "aarch64" => "arm64",
            "ppc64el" | "ppc64le" => "powerpc",
            "s390x" => "s390",
            "riscv64" => "riscv",
            _ => return None,
        })
    }
}

/// Whether a source file is part of a kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Presence {
    /// Always active.
    BuiltIn,
    /// Part of this module.
    Module(String),
    /// Left out. Holds the reason.
    Absent(String),
    /// Not known.
    Unknown,
}

/// Looks up one source file. `nearest` is the version that was looked at and is
/// closest to this kernel.
fn presence(file: &SourceFile, kernel: &Kernel, nearest: Option<Version>) -> Presence {
    let exact = kernel.close_to_upstream && nearest == kernel.version;
    if let Some(rest) = file.path.strip_prefix("arch/") {
        let architecture = rest.split('/').next().unwrap_or_default();
        match kernel.machine {
            Some(machine) if machine == architecture => {}
            // These two share some files.
            Some("arm64") if architecture == "arm" => return Presence::Unknown,
            Some(_) => return Presence::Absent(format!("it is for {architecture} processors")),
            None => return Presence::Unknown,
        }
    }
    // Code moves between files. If this kernel does not have the file, the
    // vulnerable code can be in another one, with other options.
    let in_nearest = |versions: &[Version]| nearest.is_some_and(|v| versions.contains(&v));
    if !file.ways.iter().any(|(_, versions)| in_nearest(versions)) {
        return Presence::Unknown;
    }
    let mut module = None;
    let mut unclear = false;
    let mut missing: Option<BTreeSet<&str>> = None;
    let mut first = None;

    let ways = file
        .ways
        .iter()
        .filter(|(_, versions)| !exact || in_nearest(versions));
    for (way, _) in ways {
        let values: Vec<_> = way
            .options
            .iter()
            .map(|option| (option, kernel.config.value(option, exact)))
            .collect();
        let off: BTreeSet<&str> = values
            .iter()
            .filter(|(_, value)| *value == Some(Value::Off))
            .map(|(option, _)| option.as_str())
            .collect();
        if let Some(option) = off.first().copied() {
            first = first.or(Some(option));
            // An option that blocks every way explains the most.
            missing = Some(match missing {
                Some(others) => others.intersection(&off).copied().collect(),
                None => off,
            });
        } else if values.iter().any(|(_, value)| value.is_none()) {
            unclear = true;
        } else if values
            .iter()
            .any(|(_, value)| *value == Some(Value::Module))
        {
            module = module.or(Some(way.module.clone()));
        } else {
            return Presence::BuiltIn;
        }
    }
    let reason = missing
        .and_then(|options| options.first().copied())
        .or(first);
    match (module, unclear, reason) {
        (Some(module), ..) => Presence::Module(module),
        (None, false, Some(option)) => Presence::Absent(format!("CONFIG_{option} is not set")),
        _ => Presence::Unknown,
    }
}

/// Decides whether the code behind a vulnerability is part of a kernel, from
/// the source files that its fix changed. `known` lists the versions whose
/// build files were looked at.
#[must_use]
pub fn assess(files: &[SourceFile], kernel: &Kernel, known: &[Version]) -> Applicability {
    let nearest = known
        .iter()
        .copied()
        .filter(|v| Some(*v) <= kernel.version)
        .max();
    let mut module = None;
    let mut absent = None;
    let mut unclear = files.is_empty() || kernel.config.is_empty();
    for file in files {
        match presence(file, kernel, nearest) {
            Presence::BuiltIn => return Applicability::Present { module: None },
            Presence::Module(name) => {
                if kernel.modules.contains(&name) {
                    return Applicability::Present { module: Some(name) };
                }
                module = module.or(Some(name));
            }
            Presence::Absent(reason) => {
                absent = absent.or(Some(format!("{}: {reason}", file.path)))
            }
            Presence::Unknown => unclear = true,
        }
    }
    match (module, unclear, absent) {
        (Some(module), ..) => Applicability::Loadable { module },
        (None, false, Some(reason)) => Applicability::NotPresent { reason },
        _ => Applicability::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "CONFIG_ON=y\nCONFIG_MOD=m\n# CONFIG_OFF is not set\n# CONFIG_ALSO_OFF is not set\nCONFIG_TEXT=\"a\"\n# comment\n";

    fn way(options: &[&str]) -> Way {
        Way {
            options: options.iter().map(|o| (*o).to_owned()).collect(),
            module: "drivers/x/my-mod".to_owned(),
        }
    }

    const V6: Version = Version(6, 1);

    fn kernel(loaded: &str) -> Kernel {
        Kernel {
            config: Config::parse(CONFIG.as_bytes()),
            modules: Modules::parse(loaded.as_bytes()),
            machine: Some("x86"),
            version: Version::parse("6.8.0-31-generic"),
            close_to_upstream: true,
        }
    }

    fn file(path: &str, ways: Vec<Way>) -> SourceFile {
        SourceFile {
            path: path.to_owned(),
            ways: ways.into_iter().map(|w| (w, vec![V6])).collect(),
        }
    }

    fn check(files: &[(&str, Vec<Way>)], loaded: &str) -> Applicability {
        let files: Vec<_> = files
            .iter()
            .map(|(path, ways)| file(path, ways.clone()))
            .collect();
        assess(
            &files,
            &kernel(loaded),
            &[Version(5, 10), V6, Version(6, 12)],
        )
    }

    #[test]
    fn one_file() {
        let one = |ways: Vec<Way>| check(&[("drivers/a.c", ways)], "");
        let loadable = Applicability::Loadable {
            module: "drivers/x/my-mod".to_owned(),
        };
        let absent = Applicability::NotPresent {
            reason: "drivers/a.c: CONFIG_OFF is not set".to_owned(),
        };
        assert_eq!(one(vec![way(&[])]), Applicability::Present { module: None });
        assert_eq!(
            one(vec![way(&["ON"])]),
            Applicability::Present { module: None }
        );
        assert_eq!(one(vec![way(&["ON", "MOD"])]), loadable);
        assert_eq!(one(vec![way(&["ON", "OFF"])]), absent);
        assert_eq!(one(vec![way(&["OFF"]), way(&["MOD"])]), loadable);
        // Anything unclear prevents "not present".
        assert_eq!(one(vec![way(&["NEVER_HEARD_OF"])]), Applicability::Unknown);
        assert_eq!(
            one(vec![way(&["OFF"]), way(&["?"])]),
            Applicability::Unknown
        );
        assert_eq!(one(vec![]), Applicability::Unknown);
        // The reason is what blocks every way, not only one.
        assert_eq!(one(vec![way(&["ALSO_OFF", "OFF"]), way(&["OFF"])]), absent);
        // It does not matter if the file is out either way.
        assert_eq!(one(vec![way(&["OFF", "NEVER_HEARD_OF"])]), absent);
    }

    #[test]
    fn several_files() {
        let (off, module) = (vec![way(&["OFF"])], vec![way(&["MOD"])]);
        // One active file is enough.
        let mixed = [("a.c", off.clone()), ("b.c", vec![way(&["ON"])])];
        assert_eq!(check(&mixed, ""), Applicability::Present { module: None });
        // A shared header could be used elsewhere.
        assert_eq!(
            check(&[("a.c", off.clone()), ("a.h", vec![])], ""),
            Applicability::Unknown
        );
        assert!(matches!(
            check(&[("a.c", off.clone()), ("b.c", off)], ""),
            Applicability::NotPresent { .. }
        ));
        let loaded = check(&[("a.c", module)], "my_mod 16384 0 - Live 0x0\n");
        assert_eq!(
            loaded,
            Applicability::Present {
                module: Some("drivers/x/my-mod".to_owned())
            }
        );
        assert_eq!(check(&[], ""), Applicability::Unknown);
    }

    #[test]
    fn other_processors() {
        let on = || vec![way(&["ON"])];
        assert!(matches!(
            check(&[("arch/arm64/kvm/a.c", on())], ""),
            Applicability::NotPresent { .. }
        ));
        assert_eq!(
            check(&[("arch/x86/kvm/a.c", on())], ""),
            Applicability::Present { module: None }
        );
    }

    #[test]
    fn nothing_is_known_without_a_configuration() {
        let files = [file("arch/arm64/a.c", vec![])];
        assert_eq!(
            assess(&files, &Kernel::default(), &[V6]),
            Applicability::Unknown
        );
    }

    /// The file must exist in the version closest to the running one.
    #[test]
    fn code_can_be_elsewhere_in_other_versions() {
        let files = [file("a.c", vec![way(&["OFF"])])];
        let known = [Version(5, 10), V6, Version(6, 12)];
        for (release, sure) in [
            ("6.1.0-9-amd64", true),
            ("6.11.1", true),
            ("5.14.0-1.el9", false),
            ("6.12.3", false),
            ("4.18.0", false),
            ("x", false),
        ] {
            let kernel = Kernel {
                version: Version::parse(release),
                ..kernel("")
            };
            let result = assess(&files, &kernel, &known);
            assert_eq!(
                matches!(result, Applicability::NotPresent { .. }),
                sure,
                "{release}"
            );
        }
    }

    /// A configuration does not mention options whose requirements are not met.
    #[test]
    fn a_missing_option_is_off_if_the_version_is_known() {
        let old = (way(&["RENAMED"]), vec![Version(5, 10)]);
        let current = (way(&["ON", "UNMET"]), vec![V6]);
        let files = [SourceFile {
            path: "a.c".to_owned(),
            ways: vec![old, current],
        }];
        let known = [Version(5, 10), V6];
        let check = |release: &str, close_to_upstream| {
            let version = Version::parse(release);
            assess(
                &files,
                &Kernel {
                    version,
                    close_to_upstream,
                    ..kernel("")
                },
                &known,
            )
        };
        let reason = "a.c: CONFIG_UNMET is not set".to_owned();
        assert_eq!(
            check("6.1.0-9-amd64", true),
            Applicability::NotPresent { reason }
        );
        assert_eq!(check("6.8.0", true), Applicability::Unknown);
        assert_eq!(check("6.1.0-9.el9", false), Applicability::Unknown);
    }
}
