//! RPM version ordering, as implemented by `rpmvercmp` in rpm 4.15 and later.

use std::cmp::Ordering;

use crate::VersionError;

/// A parsed RPM version: `[epoch:]version[-release]`.
///
/// Equality follows rpm, so `1.05` equals `1.5` and `1.0` equals `1_0`.
#[derive(Debug, Clone, Copy)]
pub struct RpmVersion<'a> {
    /// `None` if the text names no epoch. It then counts as zero.
    pub epoch: Option<u32>,
    version: &'a str,
    /// Two versions are equal if one of them has no release.
    release: Option<&'a str>,
}

impl<'a> RpmVersion<'a> {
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
        let (epoch, rest) = match input.split_once(':') {
            Some((epoch, rest)) => {
                let valid = !epoch.is_empty() && epoch.bytes().all(|c| c.is_ascii_digit());
                let number = valid.then(|| epoch.parse().ok()).flatten();
                (Some(number.ok_or(VersionError::InvalidEpoch)?), rest)
            }
            None => (None, input),
        };
        let (version, release) = match rest.rsplit_once('-') {
            Some((_, "")) => return Err(VersionError::EmptyRevision),
            Some((version, release)) => (version, Some(release)),
            None => (rest, None),
        };
        if version.is_empty() {
            return Err(VersionError::EmptyUpstream);
        }
        Ok(Self {
            epoch,
            version,
            release,
        })
    }
}

impl Ord for RpmVersion<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        let release = || match (self.release, other.release) {
            (Some(a), Some(b)) => compare_part(a, b),
            _ => Ordering::Equal,
        };
        self.epoch
            .unwrap_or(0)
            .cmp(&other.epoch.unwrap_or(0))
            .then_with(|| compare_part(self.version, other.version))
            .then_with(release)
    }
}

impl PartialOrd for RpmVersion<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for RpmVersion<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for RpmVersion<'_> {}

/// Compares runs of digits or letters. Other characters only separate them,
/// except for tilde (sorts before everything) and caret (sorts after the end,
/// but before anything else).
fn compare_part(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        a = skip_separators(a);
        b = skip_separators(b);
        match (a.first(), b.first()) {
            (Some(b'~'), Some(b'~')) | (Some(b'^'), Some(b'^')) => {
                a = a.get(1..).unwrap_or_default();
                b = b.get(1..).unwrap_or_default();
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            (Some(b'^'), None) => return Ordering::Greater,
            (None, Some(b'^')) => return Ordering::Less,
            (Some(b'^'), Some(_)) => return Ordering::Less,
            (Some(_), Some(b'^')) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (Some(x), Some(y)) => {
                let numeric = x.is_ascii_digit();
                if numeric != y.is_ascii_digit() {
                    // Numbers are newer than letters.
                    return if numeric {
                        Ordering::Greater
                    } else {
                        Ordering::Less
                    };
                }
                let (run_a, rest_a) = split_run(a, numeric);
                let (run_b, rest_b) = split_run(b, numeric);
                let order = if numeric {
                    compare_numbers(run_a, run_b)
                } else {
                    run_a.cmp(run_b)
                };
                if order.is_ne() {
                    return order;
                }
                (a, b) = (rest_a, rest_b);
            }
        }
    }
}

fn skip_separators(text: &[u8]) -> &[u8] {
    let relevant = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'~' | b'^');
    let start = text.iter().position(relevant).unwrap_or(text.len());
    text.get(start..).unwrap_or_default()
}

fn split_run(text: &[u8], numeric: bool) -> (&[u8], &[u8]) {
    let belongs = |c: &u8| {
        if numeric {
            c.is_ascii_digit()
        } else {
            c.is_ascii_alphabetic()
        }
    };
    text.split_at(text.iter().take_while(|c| belongs(c)).count())
}

/// Compares by value, without a size limit.
pub(crate) fn compare_numbers(a: &[u8], b: &[u8]) -> Ordering {
    let strip = |n: &[u8]| n.iter().take_while(|c| **c == b'0').count();
    let (a, b) = (
        a.get(strip(a)..).unwrap_or_default(),
        b.get(strip(b)..).unwrap_or_default(),
    );
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
