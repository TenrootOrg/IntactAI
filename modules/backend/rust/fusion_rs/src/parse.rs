//! The text of a log to rows: `read`, `parse` and the formats, `thor_rows`, the free text and its indicators
//! (external_logs.py), and the case's time window (timeframe.py).

#[cfg(feature = "module")]
pub fn register(_m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    Ok(())
}
