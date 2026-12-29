//! Finds out whether the code behind a kernel vulnerability is part of a
//! kernel.
//!
//! The records of the kernel project name the source files of each fix. The
//! kernel's own build files say which option controls each source file. The
//! configuration of an installed kernel says which options are on.
//!
//! A wrong "not present" would hide a real problem. Whenever a step is
//! unclear, the answer is `Unknown`.

mod build;
mod config;

pub use build::{BuildFiles, Way};
pub use config::{Config, Kernel, Modules, SourceFile, Version, assess};
