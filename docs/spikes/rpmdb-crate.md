# Spike: is the `rpmdb` crate good enough?

Tested 2026-12-28: `rpmdb` 0.1.1 against RHEL 9 family databases and damaged input.

## Decision

**Do not use `rpmdb`. Write our own reader in phase 3, for SQLite databases only.**

The crate reads package names and versions correctly, but it returns wrong file paths, crashes or hangs on damaged input, and forces an SQLite version with a known vulnerability. A 50-line prototype avoided all of these, so the cost of writing our own is small.

## Correct output

Compared with the `rpm` command inside each image:

| Database | Packages | Crate: package fields | Crate: file paths | Prototype: both |
|---|---|---|---|---|
| UBI 9 (RHEL 9) | 188 | all match | 1 missing, **2,045 wrong** | all match |
| UBI 9 nodejs-20-minimal | 117 | all match | 1 missing, **2,045 wrong** | all match |
| Rocky 9 | 147 | all match | 1 missing, **2,045 wrong** | all match |

Fields compared: name, epoch, version, release, architecture, source RPM, vendor and module label. The nodejs image includes four packages from a module.

**Why paths are wrong.** The crate drops empty strings from lists. The root folder `/` is stored with an empty file name, so every later file in that package is paired with the wrong folder. Our `suid_unowned` rule depends on correct paths.

## Damaged and hostile input

Each case changes one RPM header: cut short, extreme values, or random bytes. Built with overflow checks on, as in our release profile.

| Result | Crate (2,628 cases) | Prototype (80,000 cases) |
|---|---|---|
| Crash (panic) | 658 (25%) | 0 |
| Hang over 3 seconds | 19 | 0 |
| Accepted with no name or version | 5 | 0 |

Of the crashes, 169 are arithmetic overflows that would pass unnoticed without overflow checks. The crate ran fewer cases because each hang costs 3 seconds.

| Database file | Crate | Prototype |
|---|---|---|
| `Packages` is a view that never ends | Ran out of memory (3 GB limit) and aborted | Rejected at once |
| One bad record among 188 | Crash, nothing returned | Reports that record, reads the rest |
| File cut in half, or missing table | Error | Error |
| Read-only folder without a `-shm` file | Error | Error. Works on a copy, as the plan already requires |

## Dependencies

- **Known vulnerability.** The crate requires `rusqlite` 0.37. With the `bundled` feature, that builds an SQLite affected by [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459): a crafted database and `-wal` file can expose uninitialised memory. Scanning an untrusted `--root` is exactly that situation.
- **Cannot be combined with a fixed version.** Cargo allows one copy of SQLite, so adding `rusqlite` 0.44 fails to resolve. `rusqlite` 0.44 alone has no known advisories.
- **Missing data.** It does not expose the signing key, which the plan uses to tell where a package came from.
- The project has one main author and few users, so fixes would probably fall to us.

## Requirements for our reader

- Open a private copy, read-only, with `trusted_schema` off and a size limit on values.
- Refuse a `Packages` entry that is not a table. Limit the number of packages.
- Check every offset and count against the data. A list can never hold more strings than bytes.
- Report an unreadable header as `ParseError` and continue with the others.
- Keep empty strings in lists.
- Keep a missing epoch distinct from epoch 0.
- Skip `gpg-pubkey` entries, which are keys and not software.
- Add a fuzz target for the header parser, seeded with real headers.

When `rusqlite` is added, `deny.toml` must also allow the Zlib licence, used by its dependency `foldhash`.

## Not tested

- Berkeley DB (RHEL 8) and `ndb` (SUSE) files, which are outside version 1.0.
- A full RHEL 9 server. The largest database here had 188 packages.
- Signing key tags in the prototype.
