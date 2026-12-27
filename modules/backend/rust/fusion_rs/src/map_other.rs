//! mappers/cloud.py, mappers/memory.py, mappers/external.py, identities.py.
#[cfg(feature = "module")]
use pyo3::prelude::*;

#[cfg(feature = "module")]
pub fn register(_m: &Bound<'_, PyModule>) -> PyResult<()> {
    Ok(())
}
