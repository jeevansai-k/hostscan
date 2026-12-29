# Phase 5 results: release

Measured 2026-12-28 and 2026-12-29. [How to use all this](release.md).

## Acceptance criteria

| Criterion | Result |
|---|---|
| A fresh installation works on every supported distribution | Passes on x86-64, see below. Real RHEL was only tested as a container image |
| Changed, expired and older bundles are refused | Passes, with signatures by the real `minisign` 0.12 |
| 24 CPU hours of fuzzing for each target without a crash | **Not reached.** Each of the 11 targets ran for 15 minutes. That found one problem, now fixed, and no crash |

## Installations

| | Tested |
|---|---|
| Virtual machines | Debian 12, Ubuntu 24.04, Rocky 9.3 (SELinux enforcing), Alpine 3.19: installation, bundle, scan, audit, software list and removal; service, timer and upgrade where there is systemd |
| Containers | Rocky 9, 9.3 and 10, AlmaLinux 9 and 10, UBI 9 and 10, Ubuntu 22.04, Debian 11 and 13, Alpine 3.19 and 3.23: installation, scan, audit, software list and removal |

- The virtual machines ran a build from before the last fixes: how the reason for "not present" is chosen, reading packages of release 10, and limits in the audit. The containers ran a build with all but the limits, and the final build was installed on Rocky 10, Debian 13 and Alpine 3.23.
- The download service was tested with internet access on Debian only. On Rocky the test ended before the first Red Hat download was done.
- The software lists match the official CycloneDX 1.6 schema.
- The kernel of Rocky 9.3 cannot restrict which files a program reads (Landlock). The scanner warns and continues with its other protections. `--require-sandbox` makes that an error.

## Found by testing

- systemd's setting `RestrictSUIDSGID` blocks the system call that keeps the scanner from being led to other files, so that the service failed on Debian. The service file explains why the setting is missing.
- Fuzzing found that an SSH configuration with many `*` in one line could keep the audit busy without end. Files that include each other many times could do the same, for `sudo` too. Both are limited now.

## More fuzzing

To reach 24 hours, run this for each target in `fuzz/fuzz_targets`:

```bash
cargo fuzz run --sanitizer none rpm_header -- -max_total_time=86400 -max_len=8192
```
