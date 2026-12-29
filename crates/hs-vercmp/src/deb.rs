//! Debian version ordering, as implemented by `dpkg --compare-versions`.

use std::cmp::Ordering;

use crate::VersionError;

/// dpkg stores the epoch in a C `int`.
const MAX_EPOCH: u32 = i32::MAX as u32;

/// A parsed Debian version: `[epoch:]upstream[-revision]`.
///
/// Equality follows dpkg, so `1.01` equals `1.1` and `0:1.0-0` equals `1.0`.
///
/// Like dpkg, this accepts printable characters that Debian policy forbids,
/// such as the underscore, because third-party packages use them. It is
/// stricter than dpkg in three ways: it rejects surrounding whitespace,
/// non-ASCII characters (which dpkg orders differently between CPU
/// architectures) and an epoch with a plus sign.
#[derive(Debug, Clone, Copy)]
pub struct DebVersion<'a> {
    epoch: u32,
    upstream: &'a str,
    revision: &'a str,
}

impl<'a> DebVersion<'a> {
    /// Parses a version.
    ///
    /// # Errors
    ///
    /// Returns an error if the version is malformed.
    pub fn parse(input: &'a str) -> Result<Self, VersionError> {
        if input.is_empty() {
            return Err(VersionError::Empty);
        }
        if !input.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(VersionError::InvalidCharacter);
        }
        // The epoch ends at the first colon, the revision starts at the last hyphen.
        let (epoch, rest) = match input.split_once(':') {
            Some((epoch, rest)) => (parse_epoch(epoch)?, rest),
            None => (0, input),
        };
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((_, "")) => return Err(VersionError::EmptyRevision),
            Some(parts) => parts,
            None => (rest, ""),
        };
        if upstream.is_empty() {
            return Err(VersionError::EmptyUpstream);
        }
        Ok(Self {
            epoch,
            upstream,
            revision,
        })
    }
}

impl Ord for DebVersion<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare_part(self.upstream, other.upstream))
            .then_with(|| compare_part(self.revision, other.revision))
    }
}

impl PartialOrd for DebVersion<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for DebVersion<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for DebVersion<'_> {}

fn parse_epoch(text: &str) -> Result<u32, VersionError> {
    // `u32::from_str` would also accept a leading plus sign.
    if !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(VersionError::InvalidEpoch);
    }
    text.parse()
        .ok()
        .filter(|epoch| *epoch <= MAX_EPOCH)
        .ok_or(VersionError::InvalidEpoch)
}

/// Compares alternating runs of non-digits and digits.
fn compare_part(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while !(a.is_empty() && b.is_empty()) {
        let (text_a, rest_a) = split_run(a, |c| !c.is_ascii_digit());
        let (text_b, rest_b) = split_run(b, |c| !c.is_ascii_digit());
        let (digits_a, rest_a) = split_run(rest_a, |c| c.is_ascii_digit());
        let (digits_b, rest_b) = split_run(rest_b, |c| c.is_ascii_digit());

        let order = compare_text(text_a, text_b).then_with(|| compare_digits(digits_a, digits_b));
        if order.is_ne() {
            return order;
        }
        (a, b) = (rest_a, rest_b);
    }
    Ordering::Equal
}

/// Splits off the longest prefix whose bytes all satisfy `belongs`.
fn split_run(bytes: &[u8], belongs: impl Fn(&u8) -> bool) -> (&[u8], &[u8]) {
    let end = bytes.iter().take_while(|c| belongs(c)).count();
    bytes.split_at(end)
}

/// Compares runs of non-digits. The end of a run sorts after a tilde and
/// before everything else.
fn compare_text(a: &[u8], b: &[u8]) -> Ordering {
    const END: i32 = 0;
    let weight_at = |run: &[u8], i: usize| run.get(i).map_or(END, |c| weight(*c));
    (0..a.len().max(b.len()))
        .map(|i| weight_at(a, i).cmp(&weight_at(b, i)))
        .find(|order| order.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// Tilde, then end of run (0), then letters, then all other characters.
fn weight(c: u8) -> i32 {
    match c {
        b'~' => -1,
        c if c.is_ascii_alphabetic() => i32::from(c),
        c => i32::from(c) + 256,
    }
}

/// Compares runs of digits by value, without a size limit.
fn compare_digits(a: &[u8], b: &[u8]) -> Ordering {
    let (_, a) = split_run(a, |c| *c == b'0');
    let (_, b) = split_run(b, |c| *c == b'0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
