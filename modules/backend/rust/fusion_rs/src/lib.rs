//! Case Analysis in Rust, behind the Python functions of services/fusion: the same names, the
//! same results. tests/test_fusion_rs*.py compare the two.
pub mod behaviour;
pub mod columns;
pub mod files;
pub mod json;
pub mod keys;
pub mod parse;
pub mod pyre;
#[cfg(feature = "module")]
pub mod py;
pub mod sigma;
pub mod ts;
pub mod value;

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
    behaviour::register(m)
}
