# Spike: size of the Ubuntu advisory database

Measured 2026-12-28 on the OSV Ubuntu dump of the same day (`Ubuntu/all.zip`, 1,003,480,822 bytes, MD5 matched the bucket's own hash).

## Decision

1. **Ubuntu support is practical.** The database for supported releases is 49 MB on disk and 4 MB compressed.
2. **Use the compact schema below, not the one in PLAN.md section 4.6.** It is about six times smaller and looked packages up 19 times faster.
3. **Drop the `versions` lists, but check each one while building.** Keep a list only if the ranges do not cover it.
4. **Keep both CVE records and Ubuntu notices (USN).** Dropping notices saves 3 MB for 24.04 and loses matches.
5. **Building locally works for phase 1 but is a poor default for users.** They would download 1 GB to get 4 MB of data. Recommendation: plan for published, signed bundles before release instead of treating them as optional.

Point 5 needs the owner's decision, because hosting brings a daily build, a signing key and feed redistribution terms.

## Sizes

| Releases included | Rows | Plan's schema | Compact schema | Compact, zstd -19 |
|---|---|---|---|---|
| 24.04 only | 831,996 | 117.7 MB | 19.8 MB | 1.8 MB |
| Supported: 22.04, 24.04, 26.04, 26.10 | 2,293,750 | 303.2 MB | 49.1 MB | 4.0 MB |
| Everything | 4,143,364 | not built | 87.3 MB | 6.6 MB |

Each set includes the matching Ubuntu Pro, FIPS, Realtime and BlueField variants. Withdrawn records (4,000) are left out.

Looking up all 1,343 test packages took 30 ms with the compact schema and 574 ms with the plan's schema (one run each, supported releases).

## Where the 10.6 GB of JSON goes

| Field | Share | Needed for matching |
|---|---|---|
| `ecosystem_specific` (binary package names) | 61.5% | No, Ubuntu matches on source names |
| `versions` | 23.8% | No, see below |
| `database_specific` | 6.4% | No |
| `package` | 5.1% | Yes |
| `ranges` | 2.5% | Yes |
| Everything else | under 2% | Severity and CVE links only |

## Are matches lost?

No. Two checks:

- All 119,993,656 listed versions fall inside the ranges of their own entry, compared with apt's version ordering.
- For the packages installed on the development host, plus three old versions and the lowest possible version of each, matches from the raw JSON and from the compact database were identical: 225,737 for supported releases and 500,944 for all releases, with none missing or extra.

Limit: both sides use the same range logic, written for this spike. It shows that compaction loses nothing, not that the feed is right.

## Updates

| Records changed in the last | Count | Zipped size in the dump |
|---|---|---|
| 1 day | 2,223 | 110 MB |
| 7 days | 17,288 | 718 MB |
| 30 days | 27,723 | 742 MB |

Ubuntu rewrites large kernel records often. Fetching only changed records helps someone who updates daily. After a week it costs 17,000 requests and most of the full download. The builder should switch to the full dump when many records changed. This is one snapshot, so the pattern may vary.

Reading the dump and extracting the needed fields took 31 seconds with six Python processes. Building one database took up to 22 seconds more.

## Feed problems the builder must handle

- **Severity without a type.** 146 entries hold only a score such as `{"score": "medium"}`. Treat these as Ubuntu's own priority.
- **Notices with no `upstream` CVE.** This affects 513 notices. For 152 of them `related` names the CVE, sometimes as `UBUNTU-CVE-…`. The other 361 name none, so report those under the notice ID.
- **CVE records with no `upstream`.** This affects 585 records. The CVE is in the record's own ID.
- **Records that disagree.** (Phase 1 replaced this rule, see [its results](../phase-1.md).) In 3,663 cases the CVE record needs a later fix than the notice, and in 1,526 it lists no fix although a notice does. Report the package as affected until every record agrees, and lower the confidence.
- **Inconsistent release names.** `Ubuntu:26.04` appears beside `Ubuntu:26.04:LTS`, and `Ubuntu:Pro:24.04:LTS:Realtime:Kernel` beside `Ubuntu:Pro:Realtime:24.04:LTS`. Map known names and report unknown ones as an error.

## Compact schema

Repeated strings are stored once, and rows are ordered by the lookup key, so no second index is needed. Source, freshness and coverage tables from PLAN.md stay as they are and add almost nothing.

```sql
CREATE TABLE ecosystem (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE) STRICT;
CREATE TABLE package   (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE) STRICT;
CREATE TABLE version   (id INTEGER PRIMARY KEY, text TEXT NOT NULL) STRICT;
CREATE TABLE cvss      (id INTEGER PRIMARY KEY, vector TEXT NOT NULL) STRICT;

CREATE TABLE advisory (
  id INTEGER PRIMARY KEY,
  native_id TEXT NOT NULL,
  vendor_severity TEXT,
  cvss_id INTEGER
) STRICT;

-- Only links that cannot be read from native_id. UBUNTU-CVE-x implies CVE-x.
CREATE TABLE advisory_cve (
  advisory_id INTEGER NOT NULL,
  cve TEXT NOT NULL,
  PRIMARY KEY (advisory_id, cve)
) STRICT, WITHOUT ROWID;

CREATE TABLE affected (
  ecosystem_id INTEGER NOT NULL,
  package_id INTEGER NOT NULL,
  advisory_id INTEGER NOT NULL,
  seq INTEGER NOT NULL,        -- more than one range per advisory
  introduced INTEGER,          -- version.id, NULL = from the beginning
  fixed INTEGER,               -- version.id, NULL = no fix known
  last_affected INTEGER,
  versions_json TEXT,          -- only versions the range does not cover
  PRIMARY KEY (ecosystem_id, package_id, advisory_id, seq)
) STRICT, WITHOUT ROWID;
```

## Not measured

- Other distributions, which have far smaller dumps.
- Canonical's own `ubuntu-security-notices` repository, where these records come from. It may allow smaller updates.
- Advisory titles and descriptions, which are not stored. All descriptions together are 59 MB uncompressed.
