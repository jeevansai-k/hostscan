//! Decides what to fix first, and applies the user's exceptions.

mod date;
mod suppress;
mod tier;
mod vex;

pub use date::{days_since_epoch, rfc3339, today};
pub use suppress::{Exceptions, PolicyError};
pub use tier::{Exposure, exposure, prioritise};
