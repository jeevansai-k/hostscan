# Phase 4 results: kernel depth

Measured 2026-12-28.

## Acceptance criteria

| Criterion | Result |
|---|---|
| 30 kernel vulnerabilities reviewed by hand without a wrong "not present" | Passes: 30 random verdicts on Debian 12, all correct |
| Annotations never remove a finding | Passes. "Not present" lowers the priority by one tier |

## Is the vulnerable code in this kernel?

The kernel project names the source files of each fix. The kernel's build files say which option controls each file. The configuration in `/boot` says which options are on.

| Verdict | Meaning | Priority | Debian 12 (6.1) | Ubuntu 24.04 (6.8) | Rocky 9.3 (5.14) |
|---|---|---|---|---|---|
| Present | Built in, or its module is loaded | Unchanged | 2,505 | 3,096 | 3,058 |
| Loadable | In a module that is not loaded | Unchanged | 5,518 | 6,999 | 4,520 |
| Not present | Left out | One tier lower | 2,355 | 1,657 | 527 |
| Unknown | Not certain | Unchanged | 1,761 | 1,156 | 2,683 |

"Loadable" does not lower the priority, because many modules load by themselves when a program needs them.

**When in doubt, the verdict is "unknown"**: for header files, for build rules that are not understood (such as those of `amdgpu`), and if the kernel version closest to this one does not have the file. Red Hat adds code from newer kernels to an old version number, so more is unknown there.

### Checked against real kernels

For all 21,901 vulnerabilities on four kernels (Debian, Rocky, Alpine and Pop!_OS), code that was called "not present" was compared with the modules that exist. It belonged to an existing module only where a module has optional parts. On Pop!_OS, those modules were searched for the functions of these parts, and none was there.

### The data

`kernel.db` (1.9 MB) holds 21,901 vulnerabilities in 10,550 source files, from kernels 5.10, 5.14, 6.1, 6.8, 6.12 and 6.18. It is made once per release of hostscan, because its sources are large:

```bash
git clone --depth 1 https://git.kernel.org/pub/scm/linux/security/vulns.git
```

```bash
target/release/hostscan-db --db target/static build-kernel --records vulns/cve/published linux-*.tar.gz
```

The archives come from kernel.org. Let the clone finish: an incomplete copy gives no error, only more "unknown". Vulnerabilities that are newer than the file are "unknown" too.

## Also new

- **Restart advice**: programs that still run code from files that an update replaced. Needs root to see all programs.
- **Processor flaws** that the kernel itself reports as open.
- **Live patches**: if any is active, the report says that some listed vulnerabilities may be fixed already. It hides nothing. This was not tested on a kernel with a real live patch.
