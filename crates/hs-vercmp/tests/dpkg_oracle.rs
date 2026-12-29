//! Compares our ordering with the real `dpkg`.
//!
//! Ignored by default because it needs dpkg. Run it with
//! `cargo test -p hs-vercmp --test dpkg_oracle -- --ignored`.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::cmp::Ordering;
use std::process::{Command, Stdio};
use std::thread;

use hs_vercmp::{Scheme, compare};

/// About a third are malformed on purpose, which leaves over 10,000 orderings.
const GENERATED_PAIRS: usize = 20_000;
const INSTALLED_PAIRS: usize = 2_000;

/// What dpkg says. `None` means it rejected one of the versions.
fn dpkg(a: &str, b: &str) -> Option<Ordering> {
    let holds = |relation: &str| {
        let status = Command::new("dpkg")
            .args(["--compare-versions", a, relation, b])
            .stderr(Stdio::null())
            .status()
            .expect("dpkg must be installed to run this test");
        match status.code() {
            Some(0) => Some(true),
            Some(1) => Some(false),
            _ => None,
        }
    };
    if holds("lt")? {
        Some(Ordering::Less)
    } else if holds("eq")? {
        Some(Ordering::Equal)
    } else {
        Some(Ordering::Greater)
    }
}

/// Returns a description of each disagreement.
fn disagreements(pairs: &[(String, String)]) -> Vec<String> {
    let workers = thread::available_parallelism().map_or(1, |n| n.get().min(8));
    thread::scope(|scope| {
        let handles: Vec<_> = pairs
            .chunks(pairs.len().div_ceil(workers).max(1))
            .map(|chunk| {
                scope.spawn(move || {
                    let check = |(a, b): &(String, String)| {
                        let (ours, theirs) = (compare(Scheme::Deb, a, b), dpkg(a, b));
                        (ours.ok() != theirs)
                            .then(|| format!("{a} vs {b}: ours {ours:?}, dpkg {theirs:?}"))
                    };
                    chunk.iter().filter_map(check).collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().expect("worker panicked"))
            .collect()
    })
}

/// Small deterministic generator (xorshift64), so failures can be reproduced.
struct Rng(u64);

impl Rng {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("31 bits fit") % limit
    }

    fn text(&mut self, alphabet: &[u8], max: usize) -> String {
        let length = self.below(max + 1);
        (0..length)
            .map(|_| char::from(alphabet[self.below(alphabet.len())]))
            .collect()
    }

    /// Starts with a letter or digit, because dpkg would read a leading hyphen
    /// as an option, and accepts a plus sign in the epoch where we do not.
    fn version(&mut self) -> String {
        let first = char::from(b"0129aZ"[self.below(6)]).to_string();
        first + &self.text(b"001299abzAZ.+~~:-_", 9)
    }

    /// Changes one character, so that both versions share a long prefix.
    fn mutate(&mut self, version: &str) -> String {
        let at = 1 + self.below(version.len());
        let (head, tail) = version.split_at(at.min(version.len()));
        let skip = self.below(2).min(tail.len());
        format!("{head}{}{}", self.text(b"019az.+~-", 1), &tail[skip..])
    }
}

fn assert_agreement(pairs: &[(String, String)]) {
    let found = disagreements(pairs);
    assert!(
        found.is_empty(),
        "{} of {} pairs disagree, for example:\n{}",
        found.len(),
        pairs.len(),
        found[..found.len().min(20)].join("\n")
    );
}

#[test]
#[ignore = "needs dpkg"]
fn agrees_on_generated_versions() {
    let mut rng = Rng(0x5eed_2026_1228);
    let pairs: Vec<_> = (0..GENERATED_PAIRS)
        .map(|i| {
            let a = rng.version();
            let b = if i % 2 == 0 {
                rng.version()
            } else {
                rng.mutate(&a)
            };
            (a, b)
        })
        .collect();

    // The test means little if most input is rejected or trivially ordered.
    let outcomes: Vec<_> = pairs
        .iter()
        .map(|(a, b)| compare(Scheme::Deb, a, b))
        .collect();
    let count = |wanted: Option<Ordering>| outcomes.iter().filter(|o| o.ok() == wanted).count();
    for outcome in [
        Some(Ordering::Less),
        Some(Ordering::Equal),
        Some(Ordering::Greater),
        None,
    ] {
        println!("{outcome:?}: {}", count(outcome));
        assert!(count(outcome) >= 200, "too few pairs give {outcome:?}");
    }
    assert_agreement(&pairs);
}

#[test]
#[ignore = "needs dpkg"]
fn agrees_on_installed_versions() {
    let output = Command::new("dpkg-query")
        .args(["-W", "-f", "${Version}\n"])
        .output()
        .expect("dpkg-query must be installed to run this test");
    let text = String::from_utf8(output.stdout).expect("versions are UTF-8");
    let mut versions: Vec<_> = text.lines().filter(|v| !v.is_empty()).collect();
    versions.sort_unstable();
    versions.dedup();
    assert!(
        versions.len() > 50,
        "only {} versions installed",
        versions.len()
    );

    // Half neighbours in text order, which are similar, and half random.
    let mut rng = Rng(0x5eed_2026_1228);
    let pairs: Vec<_> = (0..INSTALLED_PAIRS)
        .map(|i| {
            let a = rng.below(versions.len());
            let b = if i % 2 == 0 {
                (a + 1) % versions.len()
            } else {
                rng.below(versions.len())
            };
            (versions[a].to_owned(), versions[b].to_owned())
        })
        .collect();
    assert_agreement(&pairs);
}
