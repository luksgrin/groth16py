//! Error types and their Python exception mapping (§10).
//!
//! Rust `Result<_, Error>` maps to `groth16py.{EncodingError, VerificationError,
//! SetupError, WitnessError}`; curve-selection errors (unknown curve id, curve mismatch,
//! BN254-only path asked for another curve) map to the builtin `ValueError`.

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

create_exception!(groth16py, EncodingError, PyException);
create_exception!(groth16py, VerificationError, PyException);
create_exception!(groth16py, SetupError, PyException);
create_exception!(groth16py, WitnessError, PyException);

/// Internal crate error, converted to a Python exception at the FFI boundary.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("verification error: {0}")]
    Verification(String),
    #[error("setup error: {0}")]
    Setup(String),
    #[error("witness error: {0}")]
    Witness(String),
    /// Unknown curve id, or a key/file/operation on the wrong curve. Maps to `ValueError`.
    #[error("{0}")]
    Curve(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<Error> for PyErr {
    fn from(e: Error) -> PyErr {
        match e {
            Error::Encoding(m) => EncodingError::new_err(m),
            Error::Verification(m) => VerificationError::new_err(m),
            Error::Setup(m) => SetupError::new_err(m),
            Error::Witness(m) => WitnessError::new_err(m),
            Error::Curve(m) => pyo3::exceptions::PyValueError::new_err(m),
        }
    }
}

/// Register the exception classes on the extension module.
pub fn register_exceptions(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("EncodingError", py.get_type_bound::<EncodingError>())?;
    m.add("VerificationError", py.get_type_bound::<VerificationError>())?;
    m.add("SetupError", py.get_type_bound::<SetupError>())?;
    m.add("WitnessError", py.get_type_bound::<WitnessError>())?;
    Ok(())
}
