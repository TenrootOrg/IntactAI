//! correlate.py, lines 1 to 2345: `assemble` and the passes over hosts, accounts, baselines and marks.
pub mod common;

pub use common::*;

#[cfg(feature = "module")]
use pyo3::prelude::*;

#[cfg(feature = "module")]
pub fn register(_m: &Bound<'_, PyModule>) -> PyResult<()> {
    Ok(())
}
