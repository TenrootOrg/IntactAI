//! Sigma rules over rows: sigma_eval.py, edr_telemetry.py, `sigma_pass` and `correlation_pass` of external_logs.py.
pub mod compile;
pub mod correlate;
pub mod edr;
pub mod engine;
pub mod event;
mod inner;
pub mod parts;
pub mod pass;
pub mod pattern;
pub mod profiles;
#[cfg(feature = "module")]
mod py;
pub(crate) mod tables;
pub mod text;
pub mod yaml;

#[cfg(feature = "module")]
pub use py::register;
