#!/usr/bin/env python3
"""Collects the licences of everything that is inside the packages.

Writes target/notices.txt from the source of the crates, which cargo has
already downloaded, and from the texts in packaging/notices.
"""
import hashlib
import json
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROGRAMS = {
    "hostscan": "x86_64-unknown-linux-musl",
    "hostscan-db": "x86_64-unknown-linux-musl",
    "hostscan-gui": "x86_64-unknown-linux-gnu",
}
OTHER = [
    ("Rust standard library", "MIT OR Apache-2.0", "https://github.com/rust-lang/rust", None),
    ("musl", "MIT", "https://musl.libc.org", "musl.txt"),
    ("AppImage runtime, with squashfuse and libfuse (AppImage only)", "MIT, BSD-2-Clause, LGPL-2.1",
     "https://github.com/AppImage/type2-runtime", "appimage-runtime.txt"),
    ("Vulnerabilities of the Linux kernel (kernel.db)", "CVE terms of use",
     "https://git.kernel.org/pub/scm/linux/security/vulns.git", "cve-terms-of-use.txt"),
    ("Geist typeface (desktop app only)", "OFL-1.1", "https://github.com/vercel/geist-font",
     "../../crates/hostscan-gui/assets/Geist-OFL.txt"),
]
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense|ofl)", re.I)


def cargo(*args):
    return subprocess.run(["cargo", *args, "--offline", "--locked"], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout


def used_crates():
    """The crates that end up in the programs, as (name, version)."""
    found = set()
    for program, target in PROGRAMS.items():
        tree = cargo("tree", "-p", program, "-e", "normal", "--target", target, "--prefix", "none")
        for line in tree.splitlines():
            name, version = line.split()[:2]
            found.add((name, version.removeprefix("v")))
    return found


def licence_files(folder, expression):
    files = [f for f in sorted(folder.rglob("*"))
             if f.is_file() and LICENCE_FILE.match(f.name) and f.suffix not in (".rs", ".py", ".html")]
    # Where we may choose, MIT is enough.
    choice = re.fullmatch(r"[\w.\-]+(?: WITH [\w.\-]+)?(?:(?: OR |/)[\w.\-]+(?: WITH [\w.\-]+)?)+", expression)
    if choice and any("mit" in f.name.lower() for f in files):
        files = [f for f in files if not re.search("apache|zlib|unlicense|0bsd|gpl", f.name, re.I)]
    return files


def main():
    used = used_crates()
    texts, order, table, without = {}, [], [], []
    for package in json.loads(cargo("metadata", "--format-version", "1"))["packages"]:
        key = (package["name"], package["version"])
        if key not in used or package["source"] is None:
            continue
        name = " ".join(key)
        expression = package["license"] or "see its files"
        table.append(f"{name}: {expression}, {package['repository'] or 'https://crates.io/crates/' + key[0]}")
        files = licence_files(pathlib.Path(package["manifest_path"]).parent, expression)
        if not files:
            authors = ", ".join(author.split(" <")[0] for author in package["authors"])
            without.append(f"{name}: {expression}, by {authors or 'its contributors'}")
        for file in files:
            text = file.read_text(errors="replace").strip()
            digest = hashlib.sha256(" ".join(text.split()).encode()).digest()
            if digest not in texts:
                texts[digest] = (text, [])
                order.append(digest)
            if name not in texts[digest][1]:
                texts[digest][1].append(name)
    line = "=" * 78
    out = ["hostscan contains work by others, listed here with its licences.", "", *sorted(table)]
    out += [f"{name}: {licence}, {url}" for name, licence, url, _ in OTHER]
    if without:
        out += ["", "These come without a licence text of their own. The usual texts are below:", "", *sorted(without)]
    for digest in order:
        text, names = texts[digest]
        out += ["", line, "Licence of " + ", ".join(names), line, "", text]
    for name, _, _, file in OTHER:
        if file:
            out += ["", line, "Licence of " + name, line, "",
                    (ROOT / "packaging/notices" / file).read_text().strip()]
    target = ROOT / "target/notices.txt"
    target.write_text("\n".join(out) + "\n")
    print(f"{target.relative_to(ROOT)}: {len(table)} crates, {len(order)} texts, {len(without)} without a text")


main()
