//! Sigma rules over rows: sigma_eval.py, edr_telemetry.py, `sigma_pass` and `correlation_pass` of external_logs.py.

#[cfg(feature = "module")]
pub fn register(_m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    Ok(())
}
