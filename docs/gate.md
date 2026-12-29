# Build or adopt?

Checked 2026-12-28 with Grype 0.124.0 and Vuls 0.43.0.

## Decision

**Continue, but not because of better matching.** On ordinary Debian and Ubuntu systems, Vuls finds practically the same vulnerabilities. If that were the whole goal, adopting Vuls would be the right choice.

What the other two do not offer, and this project does:

1. **It works on derivatives.** Vuls stops on Pop!_OS with "Unsupported detection methods for pop". Grype compares Pop!_OS kernels with Ubuntu's unrelated ones.
2. **It combines findings with the state of the machine**: which vulnerable service accepts connections, and which settings are unsafe. This is phase 2.
3. **It says what it could not assess.**
4. **It is light.** The databases take 133 MB. The Vuls database takes 17 GB.

Reconsider if phase 3 (RPM and Alpine) turns out expensive. Vuls supports those already.

## Systems

The plan asked for three real machines. These are one physical desktop and two virtual machines. Both virtual machines booted official cloud images with their own kernels.

| System | Kernel | Packages |
|---|---|---|
| Pop!_OS 24.04 desktop | 7.3.9 (System76) | 2,768 |
| Debian 12 image from May 2023 | 6.1.0-9 | 322 |
| Ubuntu 24.04 image from April 2024 | 6.8.0-31 | 619 |

## Results

Number of CVEs and notices:

| | hostscan | Vuls | Both |
|---|---|---|---|
| Debian 12 | 13,364 | 13,380 | 13,353 |
| Ubuntu 24.04 | 14,183 | 13,915 | 13,914 |
| Pop!_OS | 3,697 findings | not supported | |

**Only Vuls**

- Debian, 27: Debian's temporary IDs for issues without a CVE, which our feed does not carry, and notices about regressions and time zones, which we drop on purpose. One notice is listed by us under its CVE.
- Ubuntu, 1: **a real miss.** CVE-2026-40558 in `perl`. The record in our feed leaves out 24.04 by mistake. Of about 170 similar cases checked, this is the only wrong one. The package is still reported because of other CVEs in the same notice.

**Only hostscan**

- Ubuntu, 269: 45 were checked against Ubuntu's tracker and all are right. Most are new and marked "needs triage". 10 are vulnerabilities without a CVE, for example in OpenSSL and PAM.
- Debian, 11: recent CVEs without a fix. Not checked one by one.

**Grype**

- For packages, it agrees on both systems. It found nothing on Debian that we missed. On Ubuntu it had 41 more: 38 are withdrawn, and 3 do not concern the package.
- For the Debian kernel, it needs the kernel files. It then matches NVD data against `6.1.0-9`, which is Debian's name for the kernel. The real version is 6.1.27. Since that name says nothing about fixes, results for an updated kernel are likely to include fixed ones (not tested).
