# Phase 3 results: Red Hat family and Alpine

Measured 2026-12-28 and 2026-12-29.

## Acceptance criteria

| Criterion | Result |
|---|---|
| The version ordering agrees with `rpm` and `apk` | Passes: 10,000 random pairs each against rpm (Rocky 9), apk 2 (Alpine 3.19) and apk 3 (Alpine 3.23), no difference. `ci/test-version-order.sh` repeats this |
| Rocky case from the plan | Passes: `openssl 1:3.0.7-24.el9` is reported for CVE-2024-6119, fixed in `1:3.0.7-28.el9_4` |
| A Red Hat vulnerability without a fix shows up as such | Passes. An up-to-date RHEL 9 image has 382, with Red Hat's plans, such as "Will not fix" |
| Another module stream produces no finding | Passes (unit test) |

## Supported releases

RHEL, Rocky Linux and AlmaLinux 9 and 10, and Alpine. On 13 images the list of installed packages was identical to what `rpm`, `dpkg` or `apk` reports.

## Where the data comes from

| Distribution | Source | First download | Later |
|---|---|---|---|
| RHEL | Red Hat's own VEX files | 499 MB | One small file for each change |
| Rocky, AlmaLinux, Alpine | OSV | 8 to 12 MB each | Only changes |

- All four together took 4 minutes 20 seconds the first time and 12 seconds after that.
- Red Hat also publishes a PGP signature for its archive. **The updater does not check it.** It relies on HTTPS.
- A database made from a file (`--dump`) does not know when each record changed. Its first online update downloads everything again.

## Decisions

- **Rocky and AlmaLinux also use Red Hat's data.** Their own lists hold only vulnerabilities with a fix. The rest come from Red Hat, whose sources they share, are marked as such, and get medium confidence. What the distribution says itself always wins.
- **Alpine lists only what it has fixed**, and hardly anything about its kernel. The report says both.
- **Extended support** (EUS and similar) counts for RHEL only, and such fixes are labelled.
- An identical value stored twice in a package header is accepted, since RHEL 10 does that. Two different values are rejected.

## Comparison with Grype

Numbers of vulnerabilities per package, on container images. Release 10 was not compared.

| Image | Both | Only Grype | Only hostscan |
|---|---|---|---|
| Rocky 9.3 | 785 | 27 | 0 |
| Rocky 9 | 445 | 8 | 0 |
| AlmaLinux 9 | 461 | 6 | 9 |
| UBI 9 | 375 | 4 | 0 |
| UBI 9 with Node.js 20 | 378 | 7 | 0 |
| Alpine 3.19 | 21 | 3 | 0 |
| Alpine 3.23 | 19 | 2 | 0 |

- 20 of the 27 on Rocky 9.3 are `vim-minimal`. Red Hat's data contradicts itself: "not affected" for the normal release, "fixed" for extended support. hostscan follows the entry for the normal release, so these could be real.
- `acl` and `libacl`: Red Hat lists `libacl` as not affected.
- `popt`, `libmodulemd`, `librepo` and `openldap`: Red Hat names the source and some packages built from it, but not the installed one. hostscan takes that literally.
- Alpine: Grype guesses from the NVD. Alpine does not list these.
- The 9 on AlmaLinux are `curl` fixes from AlmaLinux's own notices.

## Found by testing on real systems

- Rocky's packages for Secure Boot, the kernel among them, have another vendor name. They were first treated as foreign, so the kernel was skipped.
- On release 10 of all three distributions most packages could not be read at first.
- The report now always names a kernel that it could not assess first.
