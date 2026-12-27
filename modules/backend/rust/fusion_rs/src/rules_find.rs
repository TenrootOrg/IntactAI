//! rules_detections.py, rules_identity.py and what is left of rules_process.py.
#[cfg(feature = "module")]
use pyo3::prelude::*;

#[cfg(feature = "module")]
pub fn register(_m: &Bound<'_, PyModule>) -> PyResult<()> {
    Ok(())
}
