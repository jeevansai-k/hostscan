# Packages, bundles and software list

## Packages

```bash
packaging/build-static.sh
```

```bash
packaging/build-packages.sh
```

These need Docker, and `target/static/kernel.db` ([how to make it](phase-4.md#the-data)). The result is a `.deb`, `.rpm` and `.apk` in `target/packages`, with checksums. The [desktop app](desktop.md) has its own packages. The programs are static, so one build runs everywhere. Only x86-64 was built and tested.

Finished packages are on the [releases page](https://github.com/jeevansai-k/hostscan/releases). They are not signed. To check that a download is complete, put `SHA256SUMS` next to it:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

The packages contain `notices.txt`, the licences of the libraries and data in them. `packaging/notices.py` collects it. hostscan itself has no licence yet, so `license` in `packaging/nfpm.yaml` and `packaging/desktop/nfpm.yaml` says "Undecided".

## Daily scan

Nothing runs by itself after the installation. To download advisories and scan every day:

```bash
sudo systemctl enable --now hostscan.timer
```

The report is `/var/log/hostscan/report.json`, readable by root only. The download runs as its own user, which can write to `/var/lib/hostscan` and nowhere else. On Alpine, which has no systemd, use `cron`.

## Bundles, for machines without internet access

A bundle holds the databases and a signed list of them. All databases together are about 23 MB, instead of downloads of 1.6 GB.

On a machine with internet access, once:

```bash
minisign -G -p bundle.pub -s bundle.key
```

For each bundle, with a number that always rises:

```bash
hostscan-db export bundle --bundle-version 2026122901
```

```bash
minisign -S -s bundle.key -m bundle/manifest.json
```

On the other machines, with `bundle.pub` in `/etc/hostscan/`:

```bash
sudo hostscan-db import bundle
```

A bundle is refused if it was changed, was signed by someone else, is older than the last one, or has expired (after 14 days, or `--valid-days`). The signature proves who made the bundle, not that the vendors' data was genuine.

**Before giving bundles to others, check the terms of each feed.** That has not been done.

## Software list (SBOM)

```bash
hostscan sbom --output packages.json
```

This lists the installed packages in CycloneDX 1.6.
