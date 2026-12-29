//! Adds an AppImage to the app menu.
//!
//! A window cannot bring its own icon on Wayland. The desktop takes it from the
//! menu entry with the same name, and shows a gear if there is none. A package
//! installs that entry. An AppImage has to add it itself.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The same name as in `APP_ID`.
const ENTRY: &str = "applications/hostscan.desktop";
const TEMPLATE: &str = include_str!("../../../packaging/desktop/hostscan.desktop");
/// Marks an entry as ours. Others are never changed.
const MARK: &str = "X-Hostscan-AppImage=true";
const ICONS: &str = "icons/hicolor";
/// Where the package puts its entry.
const SYSTEM: &str = "/usr/share";

/// Adds this AppImage to the menu, or removes it if the package is installed.
/// Nothing else depends on this, so a failure is only mentioned.
pub(crate) fn update() {
    let Some(data) = data_home() else { return };
    let result = if Path::new(SYSTEM).join(ENTRY).exists() {
        // The entry in the home folder would win and start the AppImage.
        remove(&data)
    } else if let Some((image, contents)) = running_image() {
        add(&data, &image, &contents.join("usr/share").join(ICONS))
    } else {
        Ok(())
    };
    if let Err(error) = result {
        eprintln!("warning: the app menu could not be updated: {error}");
    }
}

fn data_home() -> Option<PathBuf> {
    env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| Some(env::home_dir()?.join(".local/share")))
}

/// The file of this AppImage, and the folder where its contents are.
fn running_image() -> Option<(PathBuf, PathBuf)> {
    let image = PathBuf::from(env::var_os("APPIMAGE")?);
    let contents = fs::canonicalize(env::var_os("APPDIR")?).ok()?;
    // Everything that another AppImage starts, such as an editor with a
    // terminal, inherits its variables.
    let is_ours = env::current_exe().ok()? == contents.join("usr/bin/hostscan-gui");
    (is_ours && image.is_absolute() && image.is_file()).then_some((image, contents))
}

fn add(data: &Path, image: &Path, icons: &Path) -> io::Result<()> {
    let target = data.join(ENTRY);
    if target.exists() && !is_ours(&target) {
        return Ok(());
    }
    let Some(text) = image.to_str().and_then(entry) else {
        return Err(io::Error::other("the path has unusual characters"));
    };
    // First the icons, because the desktop reacts to the entry.
    for icon in icon_files(icons)? {
        write(&data.join(ICONS).join(&icon), &fs::read(icons.join(&icon))?)?;
    }
    write(&target, text.as_bytes())
}

fn remove(data: &Path) -> io::Result<()> {
    let target = data.join(ENTRY);
    if !is_ours(&target) {
        return Ok(());
    }
    for icon in icon_files(&data.join(ICONS))? {
        fs::remove_file(data.join(ICONS).join(icon))?;
    }
    fs::remove_file(target)
}

fn is_ours(entry: &Path) -> bool {
    fs::read_to_string(entry).is_ok_and(|text| text.lines().any(|line| line == MARK))
}

/// The icons of this app in an icon theme, one for each size.
fn icon_files(theme: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for size in fs::read_dir(theme)? {
        let size = PathBuf::from(size?.file_name()).join("apps");
        for name in ["hostscan.png", "hostscan.svg"] {
            let icon = size.join(name);
            if theme.join(&icon).is_file() {
                found.push(icon);
            }
        }
    }
    Ok(found)
}

/// Replaces a file in one step. Without a change, the desktop has nothing to
/// load again.
fn write(target: &Path, content: &[u8]) -> io::Result<()> {
    if fs::read(target).is_ok_and(|old| old == content) {
        return Ok(());
    }
    if let Some(folder) = target.parent() {
        fs::create_dir_all(folder)?;
    }
    let new = target.with_extension("new");
    fs::write(&new, content)?;
    fs::rename(new, target)
}

/// The menu entry for an AppImage. `None` if the path could add lines to it.
fn entry(image: &str) -> Option<String> {
    if image.chars().any(char::is_control) {
        return None;
    }
    // This hides the entry when the AppImage is gone.
    let exists = image.replace('\\', r"\\");
    let lines = TEMPLATE.lines().map(|line| {
        if line.starts_with("Exec=") {
            format!("Exec={}\nTryExec={exists}", quoted(image))
        } else {
            line.to_owned()
        }
    });
    let lines: Vec<_> = lines.chain([MARK.to_owned()]).collect();
    Some(lines.join("\n") + "\n")
}

/// A program for `Exec`, as the Desktop Entry Specification quotes it. After
/// that, the rules for all text in such files double each backslash again.
fn quoted(program: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._-+".contains(c);
    if program.chars().all(is_plain) {
        return program.to_owned();
    }
    let mut text = String::from("\"");
    for c in program.chars() {
        match c {
            '\\' => text.push_str(r"\\\\"),
            '"' | '`' | '$' => text.extend([r"\\", c.encode_utf8(&mut [0; 4])]),
            // Codes such as %f stand for files.
            '%' => text.push_str("%%"),
            _ => text.push(c),
        }
    }
    text + "\""
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = env::temp_dir().join(format!("hostscan-{name}-{}", std::process::id()));
            fs::create_dir_all(path.join("theme/scalable/apps")).unwrap();
            fs::write(path.join("theme/scalable/apps/hostscan.svg"), "<svg/>").unwrap();
            fs::write(path.join("theme/scalable/apps/other.svg"), "<svg/>").unwrap();
            fs::write(path.join("theme/index.theme"), "").unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn adds_and_removes_the_entry() {
        let folder = Folder::new("menu");
        let (data, theme) = (folder.0.join("data"), folder.0.join("theme"));
        let icon = data.join("icons/hicolor/scalable/apps/hostscan.svg");
        add(&data, Path::new("/opt/a.AppImage"), &theme).unwrap();
        // Moved to another place.
        add(&data, Path::new("/opt/b.AppImage"), &theme).unwrap();
        let text = fs::read_to_string(data.join(ENTRY)).unwrap();
        assert!(text.contains("\nExec=/opt/b.AppImage\nTryExec=/opt/b.AppImage\nIcon=hostscan\n"));
        assert!(icon.exists());
        assert!(!icon.with_file_name("other.svg").exists());
        remove(&data).unwrap();
        assert!(!data.join(ENTRY).exists() && !icon.exists());
        remove(&data).unwrap();
    }

    #[test]
    fn leaves_the_entries_of_others_alone() {
        let folder = Folder::new("menu-others");
        let target = folder.0.join(ENTRY);
        write(&target, b"[Desktop Entry]\nName=mine\n").unwrap();
        add(&folder.0, Path::new("/a"), &folder.0.join("theme")).unwrap();
        remove(&folder.0).unwrap();
        assert!(fs::read_to_string(target).unwrap().contains("Name=mine"));
    }

    #[test]
    fn a_path_cannot_add_commands() {
        assert_eq!(quoted("/opt/x-1.0_a.AppImage"), "/opt/x-1.0_a.AppImage");
        assert_eq!(quoted("/my apps/50%"), r#""/my apps/50%%""#);
        assert_eq!(quoted(r#"/a"$(b)`\"#), r#""/a\\"\\$(b)\\`\\\\""#);
        assert_eq!(entry("/a\nExec=evil"), None);
        // The spec wants the keys in one group, so nothing may follow another.
        assert_eq!(entry("/a b").unwrap().matches('[').count(), 1);
    }
}
