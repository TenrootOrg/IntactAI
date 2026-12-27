//! Case Analysis in Rust, behind the Python functions of services/fusion: the same names, the
//! same results. tests/test_fusion_rs*.py compare the two.
pub mod anomaly;
pub mod behaviour;
pub mod columns;
pub mod map_agentic;
pub mod map_other;
pub mod corr_a;
pub mod corr_b;
pub mod corr_c;
pub mod rules_find;
pub mod details;
pub mod fieldspec;
pub mod injection;
pub mod files;
pub mod find_rows;
pub mod json;
pub mod keys;
#[cfg(feature = "module")]
pub mod model_py;
pub mod parse;
pub mod piece;
pub mod waste;
pub mod pyre;
#[cfg(feature = "module")]
pub mod py;
pub mod rules_process;
pub mod secret_args;
pub mod resolve;
pub mod schema;
pub mod severity;
pub mod sigma;
pub mod ts;
pub mod value;
pub mod weighting;

#[cfg(feature = "module")]
use pyo3::prelude::*;

#[cfg(feature = "module")]
#[pymodule]
fn fusion_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    py::register(m)?;
    parse::register(m)?;
    columns::register(m)?;
    files::register(m)?;
    sigma::register(m)?;
    piece::register(m)?;
    waste::register(m)?;
    fieldspec::register(m)?;
    details::register(m)?;
    secret_args::register(m)?;
    weighting::register(m)?;
    injection::register(m)?;
    rules_process::register(m)?;
    behaviour::register(m)?;
    map_agentic::register(m)?;
    map_other::register(m)?;
    corr_a::register(m)?;
    corr_b::register(m)?;
    corr_c::register(m)?;
    rules_find::register(m)?;
    model_py::register(m)
}
