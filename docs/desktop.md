# Desktop app

`hostscan-gui` shows what the command-line programs find. It is written in Rust with [egui](https://github.com/emilk/egui).

## Install

From the [releases page](https://github.com/jeevansai-k/hostscan/releases):

| File | For |
|---|---|
| `hostscan-desktop_0.1.2_amd64.deb` | Ubuntu 22.04 and later, Debian 12 and later, and systems based on them. Replaces the package `hostscan` and includes its programs |
| `hostscan-0.1.2-x86_64.AppImage` | Any distribution with glibc 2.35 or later. Needs no installation |

```bash
sudo apt install ./hostscan-desktop_0.1.2_amd64.deb
```

**Icon.** Desktops take the icon of a window from the app menu. The package installs an entry there. The AppImage adds one for you when it starts: `~/.local/share/applications/hostscan.desktop`, and icons in `~/.local/share/icons/hicolor`. The entry follows the file if you move it, disappears from the menu if you delete the file, and is removed when the app starts and the package is installed. An entry that you made yourself stays as it is.

The AppImage also runs the command-line programs, for example `hostscan-0.1.2-x86_64.AppImage scan --all`. On systems that hostscan has no data for, such as Fedora, the app starts and says so.

## How it works

- The app reads nothing from the system itself. It starts `hostscan`, which works in its sandbox, and shows the report. Downloads are done by `hostscan-db`, and stop if the window closes.
- **Check as administrator** starts `/usr/bin/hostscan desktop-check` through `pkexec`, and asks for the password each time. Any program can open that password window, so this command takes the folder with the databases and nothing else: it cannot write files. Only the installed package offers it: root should not run files from an AppImage, which other programs could replace. That check opens the databases in your home folder as root, as `sudo hostscan scan` does.
- Text from packages and advisories is only ever shown as text. Names with unusual characters never become part of a command.
- Keys: Ctrl+1 to Ctrl+5 for the pages, Ctrl+F to search, Ctrl+R to check again, Esc to close the details.

## Design

- Always dark, in neutral greys, with one green accent for actions. Six colours say how urgent a package is, from warm and bright to cool and dark: red (act now), amber (high), yellow (planned), blue (low), green (nothing known) and violet rings (not checked). They were chosen with a simulation of red-green colour blindness: every two of them stay different. A test checks that all text has a contrast of at least 4.5 to 1.
- On the summary, each dot is an installed package. Packages that could not be checked have dots too. The field is as wide as the page and grows with the window. When the pointer comes to a colour, in the field or in its key, the dots of that colour jump once, starting at the pointer, and the others fade back. With "reduce motion" they only fade.
- What the user moves follows springs (`spring.rs`): the details panel can be caught, turned around or thrown away at any moment.
- What enters follows the curves and staggers of GSAP (`motion.rs`), and the mouse wheel scrolls as in Lenis (`scroll.rs`). Both are libraries for web pages, so only their formulas are used here. A touchpad moves the page directly.
- Nothing moves while nothing happens: without input, the app uses no processor time.
- "Reduce motion" of the desktop turns movement into fading, and "increase contrast" makes lines and secondary text stronger.

## Build

Needs Docker, and the results of [the other packages](release.md):

```bash
packaging/build-static.sh && packaging/build-packages.sh && packaging/build-desktop.sh
```

## Tested

In containers with a virtual screen, on 2026-12-29:

| | |
|---|---|
| `.deb` on Ubuntu 22.04 and 24.04, and Debian 12 and 13 | Installation with its listed dependencies only, scan, audit, removal |
| Check as administrator on Ubuntu 24.04 and Debian 12 | With the real `pkexec`: refused without permission, complete with it. The password window itself was not tested |
| AppImage | Window on Ubuntu 24.04 (X11 and Wayland) and Fedora 45 (X11), command line on Pop!_OS 24.04 |
| Download | Stops with the button, when the window closes, and when it is killed |

Also see the [stress test](stress-test.md).

Not tested: a real graphics card, a screen reader (all controls have names for one), and scaled displays.
