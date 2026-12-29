# Stress and security test

Done on 2026-12-29 with version 0.1.0, on Pop!_OS 24.04 and in containers without a network.

## What was tested

| Part | Test | Result |
|---|---|---|
| 11 parsers | 15 minutes of fuzzing each, one billion runs in total | No crash, no endless loop |
| Scanner | 22 hostile systems: pipes, links and folders in place of files, links out of the system, 200,000 packages, versions of 60 MB, terminal codes in names, configuration files that include each other | Always ends by itself, with a report or an error |
| Scanner | 400 damaged databases | Always ends by itself, with a report or an error |
| Downloader | 10 hostile feeds: cut off, damaged, 4 GB packed into a small file, file names that lead out of the folder | Rejected, or the bad records are left out and named. Nothing is written elsewhere |
| Window | 2,000 random clicks, keys, drags and sizes | Keeps working |
| Window | 9 absurd reports, 9 ways in which the scanner can fail | Keeps working |
| Window | 1,250 checks in a row, 120 quick starts and stops of a download | Memory stays level at 240 MB. No download is left behind |
| Dependencies | `cargo deny` with the RustSec list, and a search for flaws in the bundled C code: SQLite 3.55.0, zstd 1.6.0, musl | Nothing in the Rust code. SQLite: see below. musl has open flaws in functions that hostscan does not use |

## What it found

All of these are fixed and have a test, except where noted.

| Problem | Effect |
|---|---|
| The password window accepted all options of `hostscan scan` | Another program of the user could open the window, which says "It only reads". With the password, it could have a report written over any file, or read a line of a file such as `/etc/shadow` in an error message |
| The page "Vulnerabilities" during the first check | The app closed. A small number was too large for its type |
| Names or versions of more than 65,535 characters | The report as a table stopped, so one broken package hid all findings |
| A version of 60 MB | 3 GB of memory |
| A hostile feed | 4 GB of memory. Not covered by a test, but by the stress test |
| A report with an absurd number of packages | The app froze |
| Terminal codes in the name of a system, in error messages and JSON | Scanning a hostile disk could change the terminal |
| SQLite's full-text search was built in, although nothing uses it. Three flaws are open in 3.55.0 (CVE-2026-152923, CVE-2026-154739, CVE-2026-154740) | A hostile disk could start this code in the sandbox. The known flaws need queries that hostscan does not make, so this was a precaution. The code is left out now |
| A check as administrator that fails | The app could show "Checking" for ever. No test |
| Stopping a download in the moment it starts | The download could go on. No test |
| Building the AppImage while the old one runs | The running app could crash. No test |

## Limits

- The fuzzing was 15 minutes for each parser, not 24 hours. See [phase 5](phase-5.md).
- Nobody else has reviewed the code.
- A report with 400,000 findings, a hundred times more than on a real desktop, needs 2 GB of memory in the window.
