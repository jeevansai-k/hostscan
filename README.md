<p align="center">
  <a href="https://jeevansai-k.github.io/hostscan/"><img src="design/readme/hero.svg" width="100%" alt="Two eyes open in the dark: Something is hiding in your Linux box. A cat pops out of a cardboard box: Relax. That’s the inspector. hostscan finds known vulnerabilities and unsafe settings, offline."></a>
</p>

<p align="center">
  <a href="https://jeevansai-k.github.io/hostscan/"><b>Website</b></a> &nbsp;·&nbsp;
  <a href="#the-film">Film, 40 seconds</a> &nbsp;·&nbsp;
  <a href="#let-the-cat-in">Let the cat in</a> &nbsp;·&nbsp;
  <a href="#a-box-in-a-box">How it is built</a> &nbsp;·&nbsp;
  <a href="docs">Measurements</a>
</p>

People call a computer a box. Cats inspect boxes. **hostscan** goes through the packages, the kernel and the settings of your Linux system, tells you which known vulnerabilities matter first, and says plainly what it could not check.

It reads. It never changes anything. The scan needs no network and no root.

## The film

<a href="https://jeevansai-k.github.io/hostscan/#film"><img src="design/readme/film.webp" width="100%" alt="The launch film, 40 seconds. Something is hiding in your Linux box: a cat, the inspector. The app gives every package a dot, shows first what attackers already use, finds the fix and explains unsafe settings. Not checked does not mean safe. Every box needs a cat."></a>

GitHub plays it without sound. It is better with the double bass and the finger snaps: [watch it on the website](https://jeevansai-k.github.io/hostscan/#film), or [open the video](https://jeevansai-k.github.io/hostscan/media/film.mp4).

## Every package gets a dot

<img src="design/readme/dots.svg" width="100%" alt="495 dots, one for each installed package. Group by group they jump: 8 act now, 50 high, 164 planned, 43 low, 230 nothing known.">

A real result: Ubuntu 24.04 as first released, 495 packages, no updates. In the app you point at a colour, and its dots jump.

| | Dots | Meaning |
|---|---|---|
| Red | **Act now** | Attackers are known to use it ([CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)) |
| Amber | **High** | Likely to be attacked within 30 days ([EPSS](https://www.first.org/epss/)), or severe and reachable from other machines |
| Yellow | **Planned** | At least medium severity, and a fix exists |
| Blue | **Low** | No fix yet, or little impact |
| Green | **Nothing known** | Nobody has reported a flaw in this version |
| Violet rings | **Not checked** | hostscan cannot tell. That does not mean safe |

<img src="design/readme/app.png" width="100%" alt="The app: 5 vulnerabilities need attention now, with a field of coloured dots, numbers for each level, and the command that installs the updates.">

## What the cat brings you

- **The urgent things first.** Sorted by what attackers do, not by how bad a flaw sounds. Every finding says why it is where it is.
- **The fix, if there is one.** As a command to copy. You run it, not the cat.
- **Unsafe settings.** 25 checks for SSH, `sudo`, the kernel, the network and file permissions, each with a reason and a remedy.
- **The gaps.** Software without security data, checks that need root, old data, releases without support: all of it is listed, not left out.

## Let the cat in

Pick your box on the [releases page](https://github.com/jeevansai-k/hostscan/releases/latest). All of them are for x86-64.

| Your system | File |
|---|---|
| Desktop with Ubuntu 22.04 or later, Debian 12 or later, Pop!_OS | `hostscan-desktop_0.1.2_amd64.deb` |
| Any other desktop with glibc 2.35 or later | `hostscan-0.1.2-x86_64.AppImage` |
| Debian or Ubuntu server | `hostscan_0.1.2_amd64.deb` |
| RHEL, Rocky Linux, AlmaLinux | `hostscan-0.1.2-1.x86_64.rpm` |
| Alpine | `hostscan_0.1.2_x86_64.apk` |

The first two have the app and the commands, the others the commands only. In the folder of the download:

```bash
sudo apt install ./hostscan-desktop_0.1.2_amd64.deb
```

Download the security data for this system. The first time, Ubuntu needs about 1 GB, Red Hat, Rocky and AlmaLinux about 500 MB, Debian about 100 MB. Later runs fetch only what changed.

```bash
hostscan-db update
```

Open the window, or stay in the terminal:

```bash
hostscan-gui
```

```bash
hostscan scan
```

In the app, a button downloads the data. To build hostscan from source, with Rust 1.100 or later:

```bash
git clone https://github.com/jeevansai-k/hostscan.git && cd hostscan && cargo build --release
```

The programs are then in `target/release`. The scripts in [`packaging`](packaging) make the packages of [the app](docs/desktop.md) and [the commands](docs/release.md).

## In a terminal

| Command | What it does |
|---|---|
| `hostscan scan` | Finds known vulnerabilities in packages and the running kernel |
| `hostscan audit` | Finds unsafe settings |
| `hostscan sbom` | Lists the installed packages in CycloneDX format |
| `hostscan-db update` | Downloads security data. The only command with network access |

Useful options: `--all` lists each vulnerability, `--format json` is for other programs, `--root DIR` checks a mounted disk, `--output FILE` writes a report only you can read, and `--suppress FILE` hides findings you have [reviewed](docs/phase-2.md#exceptions).

As root, they can say more: which programs accept connections, which need a restart after an update, and who can use `sudo` without a password. The files are still read by a process without privileges.

| Exit status | Meaning |
|---|---|
| 0 | Nothing found |
| 1 | Vulnerabilities or unsafe settings at or above `--fail-on` (default: medium) |
| 2 | The program failed |
| 3 | Nothing found, but parts could not be assessed |

[A daily scan, and updates for machines without internet access](docs/release.md) have their own page.

## A box in a box

<img src="design/readme/box.svg" width="100%" alt="hostscan opens the few files it needs and never looks inside them. A worker in a box inside reads everything, without root, network, starting programs or writing files. hostscan-db, outside, is the only part with a network cable.">

A security tool reads files that an attacker may have written. So the part that reads them is locked in: Landlock limits the files it can see (from Linux 5.13 on), seccomp the system calls it can make, and root is given up before the first byte. [The parsers are fuzzed](docs/stress-test.md), and a test proves with every change that the scanner contains no network code.

## Boxes it knows

| Works on | Releases |
|---|---|
| Debian, Ubuntu, Pop!_OS | All that still receive updates |
| RHEL, Rocky Linux, AlmaLinux | 9 and 10 |
| Alpine | All that still receive updates |

Linux Mint, KDE neon, Zorin and elementary are recognised but untested. Only x86-64 was built and tested.

## What the cat cannot do

- **Containers and language packages.** Use [Grype](https://github.com/anchore/grype) or [OSV-Scanner](https://github.com/google/osv-scanner).
- **Find more than others on plain Debian and Ubuntu.** [Vuls](https://github.com/future-architect/vuls) finds practically the same there. [The comparison](docs/gate.md) shows where hostscan differs, and a flaw that it missed.
- **Fix things for you.** On purpose.

## For people who open the box

```bash
cargo test --workspace -- --include-ignored
```

- `ci/test-no-network.sh` proves that the scanner contains no network code. `ci/test-bans.sh` proves that the dependency policy works.
- `ci/test-version-order.sh` compares the version ordering with the real `rpm` and `apk`. It needs Docker.
- After an intended change to the report, run the tests with `UPDATE_GOLDEN=1` and review the difference in `expected.json`.
- The website is in [`site`](site), without a build step. Its rules are in [`design/DESIGN.md`](design/DESIGN.md). `uv run design/readme/make.py` draws the moving pictures on this page.
- What was built and measured: [phase 1](docs/phase-1.md) (matching), [2](docs/phase-2.md) (priorities, audit, sandbox), [3](docs/phase-3.md) (Red Hat family, Alpine), [4](docs/phase-4.md) (kernel), [5](docs/phase-5.md) (release), the [desktop app](docs/desktop.md), and the [plan](PLAN.md) behind it.

## Status

Version 0.1.2. An early release. What was tested, and what was not, is written down for [the app](docs/desktop.md#tested), [the packages](docs/phase-5.md) and [under stress](docs/stress-test.md). `hostscan` is a working title. No licence has been chosen, so please ask before you use parts of the code elsewhere. The typeface is [Geist](https://github.com/vercel/geist-font), under the SIL Open Font License.

<p align="center"><br><img src="design/logo/final/app-icon.svg" width="72" alt=""><br><b>Every box needs a cat.</b></p>
