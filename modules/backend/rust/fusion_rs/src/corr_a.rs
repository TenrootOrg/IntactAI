//! correlate.py, lines 1 to 2345: `assemble` and the passes over hosts, accounts, baselines and marks.
//! `assemble.rs` has the table of all steps, also those of the other parts.
pub mod assemble;
pub mod common;
pub mod hosts;
pub mod ident;
pub mod joint;
pub mod marks;
#[cfg(feature = "module")]
mod pyapi;
pub mod quiet;
pub mod spread;

pub use common::*;
#[cfg(feature = "module")]
pub use pyapi::register;
