# Phase 2 results: priorities, audit and sandbox

Measured 2026-12-28.

## Acceptance criteria

| Criterion | Result |
|---|---|
| Each rule has a passing, a failing and a not-applicable test | Passes for all 25 rules |
| The worker cannot open a socket | Passes, tested together with 12 other ways to break out |
| The worker cannot open a file that is not listed | Passes. Needs Linux 5.13 or later |
| An expired suppression reappears | Passes, with a note in the report |

Checked as root and as an ordinary user on Debian 12 (Linux 6.1) and Ubuntu 24.04 (Linux 6.8). When started as root, the worker ran as `nobody`, with no capabilities and an active system call filter.

## Priorities

| Tier | Condition | Pop!_OS desktop | Debian image from 2023 |
|---|---|---|---|
| Act now | In the CISA catalog of exploited vulnerabilities | 3 | 19 |
| High | EPSS of 10% or more, or severe and reachable from other machines | 2 | 59 |
| Planned | At least medium severity, and a fix exists | | 11,359 |
| Low | Everything else | | 1,930 |

- Every finding lists the reasons for its tier.
- "Reachable" means that a program of the package listens beyond this machine. Firewalls are not considered. Finding the program behind a socket needs root.
- Ubuntu 24.04 lets systemd open port 22 and start SSH when needed. The scanner looks up which package owns that systemd unit, so the port counts for OpenSSH.
- If a fixed kernel is installed but not running, the advice is to restart. Checked on a real system: 11,193 kernel findings changed to "restart to use 6.8.0-163.163".

## Exceptions

`--suppress FILE` hides findings that you have reviewed:

```toml
schema = 1

[[suppress]]
id = "CVE-2024-9680"
package = "mozjs115"
justification = "vulnerable_code_not_in_execute_path"
reason = "Only used by the desktop shell, which opens no web pages"
author = "sam"
expires = "2027-03-31"
```

- `version` is optional. All other fields are required.
- `justification` is one of the OpenVEX terms, or `risk_accepted`.
- Any mistake in the file stops the scan. Expired entries stop working, and entries that match nothing are reported.
- `--vex FILE` reads OpenVEX documents. Statements for another release or version are ignored.
- Hidden findings stay in the JSON report, with the reason.

## Audit

`hostscan audit` checks 25 rules: SSH (6), kernel and network settings (10), file permissions (4), and one each for shared memory, processor protections, exposed databases, unowned set-user-ID files and passwordless `sudo`. Your own rules can replace them with `--rules FILE`. A rule can only use eight fixed probes, and cannot run commands.

The search for set-user-ID files looks at every file on local disks. It took 13 seconds for 2.4 million files, about as long as `find`.

## Sandbox

| | Parent | Worker |
|---|---|---|
| Runs as | Whoever started it, possibly root | The same user, or `nobody` instead of root |
| Reads content written by others | No | Yes |
| Files | Opens a fixed list for the worker, without reading them | A fixed list (Landlock) |
| Network, starting programs, writing files | Writes the report | None |

Two tasks run in the parent, because only root can do them: matching sockets to programs, and searching for set-user-ID files. Both look at names and permissions only.

## Differences from the plan

- The planned `sudoers_option` probe only looks for passwordless `sudo`.
- The search for set-user-ID files moved to the parent. The worker cannot look into folders that only root may enter, even if the parent opens them.
- The EPSS limit of 10% is still an assumption. It gave short lists on all three systems.

## Limits

- On kernels before 5.13, file access is not restricted. The scanner warns, or refuses with `--require-sandbox`.
- SSH `Match` blocks are not evaluated. If one could change the answer, the check is reported as not possible.
- The audit does not check firewalls.
- arm64 is untested.
