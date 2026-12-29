//! Only a bundle that is genuine, current and not older than the last one may
//! be installed.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use hs_feeds::{export_bundle, import_bundle};
use hs_vulndb::{SIGNALS_FILE, Signals, SignalsMeta};
use minisign::{KeyAlgorithm, KeyPair};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    keys: KeyPair,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fixture = Self {
            dir,
            keys: KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap(),
        };
        fs::create_dir(fixture.path("source")).unwrap();
        fixture.database(0.5);
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Replaces the database that bundles are made from.
    fn database(&self, score: f64) {
        let path = self.path("source").join(SIGNALS_FILE);
        let _ = fs::remove_file(&path);
        let scores = [("CVE-2024-1".to_owned(), score)];
        Signals::create(&path, &SignalsMeta::default(), &scores, &[]).unwrap();
    }

    fn bundle(&self, name: &str, version: u64, days: u32) -> PathBuf {
        let bundle = self.path(name);
        export_bundle(&self.path("source"), &bundle, version, days).unwrap();
        self.sign(&bundle, &self.keys);
        bundle
    }

    fn sign(&self, bundle: &Path, keys: &KeyPair) {
        let manifest = fs::File::open(bundle.join("manifest.json")).unwrap();
        let signature = minisign::sign(None, &keys.sk, manifest, None, None).unwrap();
        fs::write(bundle.join("manifest.json.minisig"), signature.to_string()).unwrap();
    }

    /// Changes the manifest and signs it again, as only the publisher could.
    fn rewrite(&self, bundle: &Path, change: impl Fn(&mut serde_json::Value)) {
        let path = bundle.join("manifest.json");
        let mut manifest = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut manifest);
        fs::write(&path, manifest.to_string()).unwrap();
        self.sign(bundle, &self.keys);
    }

    fn import(&self, bundle: &Path) -> Result<String, String> {
        let key = self.keys.pk.to_box().unwrap().to_string();
        import_bundle(&self.path("target"), bundle, &key).map_err(|error| error.to_string())
    }

    fn rejects(&self, bundle: &Path, reason: &str) {
        let before = self.score();
        let error = self.import(bundle).unwrap_err();
        assert!(error.contains(reason), "{error}");
        assert_eq!(self.score(), before, "a rejected bundle changed something");
    }

    fn score(&self) -> Option<f64> {
        let signals = Signals::open(&self.path("target").join(SIGNALS_FILE)).ok()?;
        signals.get("CVE-2024-1").unwrap().epss
    }
}

#[test]
fn installs_newer_bundles_only() {
    let f = Fixture::new();
    let first = f.bundle("first", 7, 14);
    f.database(0.9);
    let second = f.bundle("second", 8, 14);

    f.import(&first).unwrap();
    assert_eq!(f.score(), Some(0.5));
    f.import(&second).unwrap();
    assert_eq!(f.score(), Some(0.9));
    f.rejects(&first, "older than bundle 8");
    // The same one again does no harm.
    f.import(&second).unwrap();
    // Losing track must not allow a downgrade.
    fs::write(f.path("target/bundle-version"), "x").unwrap();
    f.rejects(&first, "bundle-version is damaged");
}

#[test]
fn rejects_expired_bundles() {
    let f = Fixture::new();
    f.rejects(&f.bundle("expired", 1, 0), "expired");
}

#[test]
fn rejects_what_others_made() {
    let f = Fixture::new();
    let bundle = f.bundle("a", 1, 14);
    f.sign(
        &bundle,
        &KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap(),
    );
    f.rejects(&bundle, "signature does not match");

    let bundle = f.bundle("b", 1, 14);
    let manifest = fs::read_to_string(bundle.join("manifest.json")).unwrap();
    let changed = manifest.replace("\"version\": 1", "\"version\": 2");
    assert_ne!(manifest, changed);
    fs::write(bundle.join("manifest.json"), changed).unwrap();
    f.rejects(&bundle, "signature does not match");

    fs::write(bundle.join("manifest.json.minisig"), "x").unwrap();
    f.rejects(&bundle, "signature is damaged");
    fs::remove_file(bundle.join("manifest.json.minisig")).unwrap();
    f.rejects(&bundle, "cannot read");
    let garbage = import_bundle(&f.path("target"), &bundle, "not a key").unwrap_err();
    assert!(garbage.to_string().contains("unusable public key"));
}

#[test]
fn rejects_changed_databases() {
    let f = Fixture::new();
    let bundle = f.bundle("a", 1, 14);
    let file = bundle.join("signals.db.zst");
    let mut content = fs::read(&file).unwrap();
    *content.last_mut().unwrap() ^= 1;
    fs::write(&file, content).unwrap();
    f.rejects(&bundle, "does not match the manifest");
    fs::remove_file(&file).unwrap();
    f.rejects(&bundle, "signals.db");
}

/// The publisher's key could be stolen, or the publisher could make mistakes.
#[test]
fn signed_nonsense_does_no_harm() {
    let f = Fixture::new();
    let bundle = f.bundle("a", 1, 14);
    for name in ["../../evil", "/etc/passwd", "bundle-version", "other.db"] {
        f.rewrite(&bundle, |m| m["files"][0]["name"] = name.into());
        f.rejects(&bundle, "unknown file");
    }
    // One kind of database under the name of another.
    let bundle = f.bundle("b", 1, 14);
    fs::rename(bundle.join("signals.db.zst"), bundle.join("debian.db.zst")).unwrap();
    f.rewrite(&bundle, |m| m["files"][0]["name"] = "debian.db".into());
    f.rejects(&bundle, "debian.db");
    let bundle = f.bundle("c", 1, 14);
    f.rewrite(&bundle, |m| m["files"][0]["size"] = 10.into());
    f.rejects(&bundle, "size does not match");
    f.rewrite(&bundle, |m| m["format"] = 2.into());
    f.rejects(&bundle, "another version");
}

/// `minisign` offers this one too.
#[test]
fn accepts_post_quantum_signatures() {
    let keys = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::SlhDsa).unwrap();
    let f = Fixture {
        keys,
        ..Fixture::new()
    };
    f.import(&f.bundle("a", 1, 14)).unwrap();
}
