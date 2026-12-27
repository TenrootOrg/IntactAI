//! What the columns of a log mean, and its rows' fields: `detect_columns`, `normalize`, `native_hits`,
//! `sigma_event`, `rule_fields` (external_logs.py), cloud_audit.py, services/aws/cloudtrail_enrich.py.

#[cfg(feature = "module")]
pub fn register(_m: &pyo3::Bound<'_, pyo3::types::PyModule>) -> pyo3::PyResult<()> {
    Ok(())
}
