//! Alpine version ordering, as implemented by apk-tools.
//!
//! A version is `number{.number}{letter}{_suffix{number}}{~hash}{-rN}`.

use std::cmp::Ordering;

use crate::VersionError;
use crate::rpm::compare_numbers;

/// Suffixes in their order. Those before [`RELEASE`] mark versions that are
/// older than the version without a suffix.
const SUFFIXES: [&str; 9] = ["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"];
const RELEASE: usize = 4;

/// One part of a version. The order of the variants matters when one version
/// ends before the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part<'a> {
    First(&'a [u8]),
    Number(&'a [u8]),
    Letter(u8),
    Suffix(usize),
    SuffixNumber(&'a [u8]),
    Hash(&'a [u8]),
    Revision(&'a [u8]),
}

impl Part<'_> {
    fn rank(self) -> u8 {
        match self {
            Self::First(_) => 0,
            Self::Number(_) => 1,
            Self::Letter(_) => 2,
            Self::Suffix(_) => 3,
            Self::SuffixNumber(_) => 4,
            Self::Hash(_) => 5,
            Self::Revision(_) => 6,
        }
    }

    fn is_prerelease(self) -> bool {
        matches!(self, Self::Suffix(index) if index < RELEASE)
    }
}

/// A parsed Alpine version.
#[derive(Debug, Clone)]
pub struct ApkVersion<'a>(Vec<Part<'a>>);

impl<'a> ApkVersion<'a> {
    /// Parses a version.
    ///
    /// # Errors
    ///
    /// Returns an error if the version is malformed.
    pub fn parse(input: &'a str) -> Result<Self, VersionError> {
        let invalid = VersionError::InvalidCharacter;
        let (first, mut rest) = digits(input.as_bytes());
        if input.is_empty() {
            return Err(VersionError::Empty);
        }
        if first.is_empty() {
            return Err(invalid);
        }
        let mut parts = vec![Part::First(first)];
        while let Some((c, tail)) = rest.split_first() {
            let rank = parts.last().map_or(0, |part| part.rank());
            let (part, after) = match c {
                b'.' if rank <= 1 => {
                    let (number, after) = digits(tail);
                    (Part::Number(number), after)
                }
                b'a'..=b'z' if rank <= 1 => (Part::Letter(*c), tail),
                b'_' if rank <= 4 => {
                    let end = tail.iter().take_while(|c| c.is_ascii_lowercase()).count();
                    let (name, after) = tail.split_at(end);
                    let index = SUFFIXES.iter().position(|suffix| suffix.as_bytes() == name);
                    (Part::Suffix(index.ok_or(invalid)?), after)
                }
                b'0'..=b'9' if rank == 3 => {
                    let (number, after) = digits(rest);
                    (Part::SuffixNumber(number), after)
                }
                b'~' if rank <= 4 => {
                    let end = tail
                        .iter()
                        .take_while(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                        .count();
                    let (hash, after) = tail.split_at(end);
                    (Part::Hash(hash), after)
                }
                b'-' if rank <= 5 => {
                    let (number, after) = digits(tail.strip_prefix(b"r").ok_or(invalid)?);
                    (Part::Revision(number), after)
                }
                _ => return Err(invalid),
            };
            if let Part::Number([]) | Part::Hash([]) | Part::Revision([]) = part {
                return Err(invalid);
            }
            parts.push(part);
            rest = after;
        }
        Ok(Self(parts))
    }
}

fn digits(text: &[u8]) -> (&[u8], &[u8]) {
    text.split_at(text.iter().take_while(|c| c.is_ascii_digit()).count())
}

impl Ord for ApkVersion<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        let (mut left, mut right) = (self.0.iter(), other.0.iter());
        loop {
            let (a, b) = match (left.next(), right.next()) {
                (None, None) => return Ordering::Equal,
                (Some(a), None) => {
                    return if a.is_prerelease() {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    };
                }
                (None, Some(b)) => {
                    return if b.is_prerelease() {
                        Ordering::Greater
                    } else {
                        Ordering::Less
                    };
                }
                (Some(a), Some(b)) => (*a, *b),
            };
            let order = match (a, b) {
                // As with decimal fractions: 1.05 is older than 1.1.
                (Part::Number(x), Part::Number(y))
                    if x.starts_with(b"0") || y.starts_with(b"0") =>
                {
                    x.cmp(y)
                }
                (Part::First(x), Part::First(y))
                | (Part::Number(x), Part::Number(y))
                | (Part::SuffixNumber(x), Part::SuffixNumber(y))
                | (Part::Revision(x), Part::Revision(y)) => compare_numbers(x, y),
                (Part::Letter(x), Part::Letter(y)) => x.cmp(&y),
                (Part::Suffix(x), Part::Suffix(y)) => x.cmp(&y),
                (Part::Hash(x), Part::Hash(y)) => x.cmp(y),
                // Different kinds of parts. The one that comes later in the
                // grammar means that the version proper ended earlier.
                _ if a.is_prerelease() => Ordering::Less,
                _ if b.is_prerelease() => Ordering::Greater,
                _ => b.rank().cmp(&a.rank()),
            };
            if order.is_ne() {
                return order;
            }
        }
    }
}

impl PartialOrd for ApkVersion<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for ApkVersion<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for ApkVersion<'_> {}
