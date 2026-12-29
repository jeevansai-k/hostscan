-- Repeated strings are stored once. See docs/spikes/ubuntu-db-size.md.
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;

-- Every file in the feed, to find out later which ones changed.
CREATE TABLE feed_file (name TEXT PRIMARY KEY, crc32 INTEGER NOT NULL, size INTEGER NOT NULL)
  STRICT, WITHOUT ROWID;

CREATE TABLE ecosystem (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  binary_names INTEGER NOT NULL                   -- 1: advisories name binary packages
) STRICT;
CREATE TABLE package (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE) STRICT;
CREATE TABLE version (id INTEGER PRIMARY KEY, text TEXT NOT NULL UNIQUE) STRICT;

CREATE TABLE advisory (
  id INTEGER PRIMARY KEY,
  native_id TEXT NOT NULL UNIQUE,
  vendor_severity TEXT,
  cvss_vector TEXT
) STRICT;

CREATE TABLE advisory_cve (
  advisory_id INTEGER NOT NULL REFERENCES advisory (id),
  cve TEXT NOT NULL,
  PRIMARY KEY (advisory_id, cve)
) STRICT, WITHOUT ROWID;

-- One row per affected range, ordered by the lookup key.
CREATE TABLE affected (
  ecosystem_id INTEGER NOT NULL REFERENCES ecosystem (id),
  package_id INTEGER NOT NULL REFERENCES package (id),
  advisory_id INTEGER NOT NULL REFERENCES advisory (id),
  seq INTEGER NOT NULL,
  introduced INTEGER REFERENCES version (id),     -- NULL: from the beginning
  fixed INTEGER REFERENCES version (id),          -- NULL: no fix known
  last_affected INTEGER REFERENCES version (id),
  has_range INTEGER NOT NULL,                     -- 0: only versions_json counts
  versions_json TEXT,                             -- versions the ranges miss
    module_stream TEXT,
  urgency TEXT,
  note TEXT,

  PRIMARY KEY (ecosystem_id, package_id, advisory_id, seq)
) STRICT, WITHOUT ROWID;
