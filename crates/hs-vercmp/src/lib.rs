//! Package version ordering.
//!
//! Each packaging system orders versions differently, and none of them follow
//! semantic versioning. A wrong order hides a vulnerability or invents one, so
//! input that cannot be compared is an error and never "equal".

mod apk;
mod deb;
mod rpm;

use std::cmp::Ordering;
use std::fmt;

pub use apk::ApkVersion;
pub use deb::DebVersion;
pub use hs_types::Scheme;
pub use rpm::RpmVersion;

/// Why two versions could not be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionError {
    /// The whole string is empty.
    Empty,
    /// The string contains whitespace, a control character or a non-ASCII character.
    InvalidCharacter,
    /// The part before the first colon is not a number from 0 to 2147483647.
    InvalidEpoch,
    /// Nothing is left between the epoch and the revision.
    EmptyUpstream,
    /// The string ends with a hyphen.
    EmptyRevision,
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("version is empty"),
            Self::InvalidCharacter => f.write_str("version contains an invalid character"),
            Self::InvalidEpoch => f.write_str("epoch is not a number from 0 to 2147483647"),
            Self::EmptyUpstream => f.write_str("upstream version is empty"),
            Self::EmptyRevision => f.write_str("revision is empty"),
        }
    }
}

impl std::error::Error for VersionError {}

/// Compares two versions by the rules of `scheme`.
///
/// # Errors
///
/// Returns an error if either version is malformed. Callers must report this and not treat it as "not affected".
pub fn compare(scheme: Scheme, a: &str, b: &str) -> Result<Ordering, VersionError> {
    match scheme {
        Scheme::Deb => Ok(DebVersion::parse(a)?.cmp(&DebVersion::parse(b)?)),
        Scheme::Rpm => Ok(RpmVersion::parse(a)?.cmp(&RpmVersion::parse(b)?)),
        Scheme::Apk => Ok(ApkVersion::parse(a)?.cmp(&ApkVersion::parse(b)?)),
    }
}
