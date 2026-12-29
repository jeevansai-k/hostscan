# Phase 1 results: Debian and Ubuntu, offline

Measured 2026-12-28.

## Acceptance criteria

| Criterion | Result |
|---|---|
| Debian seed case | Passes: CVE-2023-5363 is found for `libssl3` through its source package `openssl` |
| Works with networking disabled | Passes in a network namespace with no connections. A system call trace shows no sockets and no other programs started |
| No HTTP or TLS code in `hostscan` | Passes, checked in CI by `ci/test-no-network.sh` |
| Pop!_OS kernel is not compared with Ubuntu's | Passes: reported as not assessed |
| Every difference from Grype is explained | Passes on two images and one real machine, see below |
| Under 10 seconds for 3,000 packages | 0.45 seconds for 2,768 packages, 94 MB of memory |

## Compared with Grype 0.124.0

Both ran offline. Pairs are CVE and source package.

| Target | Both | Only Grype | Only hostscan |
|---|---|---|---|
| `debian:12.4` | 206 | 0 | 3 |
| `ubuntu:noble-20240423` | 220 | 0 | 6 |
| Pop!_OS 24.04 desktop, 2,768 packages | 3,654 | 2,006 | 43 |

**Only Grype, on the desktop**

| Count | Explanation |
|---|---|
| 1,750 | Pop!_OS builds its own `linux` package. Grype compares it with Ubuntu's package of the same name, for each of 11 kernel packages. The versions are unrelated, so the results mean nothing |
| 222 | Other packages that Pop!_OS, Mozilla or NodeSource built. hostscan lists them as not assessed |
| 31 | Ubuntu has withdrawn the record |
| 3 | Ubuntu's record does not list this package |

**Only hostscan**

| Count | Explanation |
|---|---|
| 5 on the images | Vulnerabilities that have a notice but no CVE: OpenSSL, PAM, util-linux, and XZ on both systems |
| 2 on the images | Debian marks one as undetermined (`pam`). The other (`zlib`) it ignores, because the flawed part is not built |
| 2 on the images | Recent CVEs that Ubuntu's tracker confirms |
| 32 on the desktop | CVEs published or changed since 20 December |
| 11 on the desktop | Ubuntu's tracker marks 10 as deferred or ignored, which means vulnerable without a planned fix. One is a false positive (CVE-2024-31585 in `ffmpeg`), which the report flags as less certain |

For 2,575 matches on the desktop, Grype says there is no fix while hostscan names one that needs Ubuntu Pro.

**Checked against the vendors' own trackers.** 50 findings and 50 non-findings per image, chosen at random. Ubuntu: 99 agree, and one is a notice without a CVE, which the tracker does not cover. Debian: 99 agree, and one is undetermined at Debian.

## What the real data taught us

Each rule below fixes a wrong result that appeared in testing, and has a test.

1. **Ubuntu lists many vulnerabilities only under `Ubuntu:Pro`.** For 24.04 that is 6,175 entries. Looking up only the normal name would miss all of them.
2. **A Pro fix does not carry over to standard builds.** `gh` was fixed in `0ubuntu0.2+esm1`, but the standard `0ubuntu0.3` is still vulnerable although its number is higher. A Pro fix only counts if the installed build is a Pro build. Ubuntu's tracker agreed in all 12 cases checked.
3. **A notice does not say which release each CVE affects.** If a CVE record exists and leaves out the release, the record is right. This removed 152 false positives on the desktop. A later check found one exception among about 170 cases, caused by an incomplete record.
4. **The CVE record outranks notices.** If they disagree on the fix, the finding stays with lower confidence. This replaces the rule in the database spike.
5. **Notices without a CVE can be real or routine.** Regressions, time zone data and similar are dropped. Vulnerabilities are kept under the notice ID.
6. **The `Maintainer` field proves nothing.** Pop!_OS kernels still name the Ubuntu Kernel Team. Only repository data shows where a package came from.
7. **Signed kernel images have their own source name.** `linux-signed-amd64` has to be looked up as `linux`.

## Updating the database

| | Debian | Ubuntu |
|---|---|---|
| Full build from a local file | 2 s | 21 s |
| Update with at most one record changed | 3 s, 8 MB | 4 s, 8 MB |
| Database size | 23 MB | 96 MB |

The plan was to fetch changed records one by one. Those downloads are not compressed, so one day of Ubuntu changes would cost about 1.2 GB, more than the full feed. The updater reads the directory of the zip file instead, compares checksums, and downloads only the parts that changed.

**Checked over the network** with 2,219 records, one full day of changes: it downloaded 134 MB instead of 1 GB, applied the changes in 3 seconds, and gave exactly the same 3.7 million rows as a full build.

## Limits

- The build-or-adopt check was finished in phase 2, see [its results](gate.md). It also covers real Debian and Ubuntu kernels.
- Grype was given package data only here, without kernel files. With them it also reports kernel vulnerabilities, based on NVD.
- Packages with an Ubuntu FIPS or Realtime subscription are treated as third party.
- Compressed apt package lists (`.lz4`) are not read. Package origins are then assumed, and the report says so.
