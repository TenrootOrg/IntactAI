//! The checks over many rows: behaviour.py.

#[cfg(feature = "module")]
pub fn register(_m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    Ok(())
}
