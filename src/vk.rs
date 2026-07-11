//! `VerifyingKey`: import / export / serialize (§5, §10).

use ark_bn254::{G1Affine, G2Affine};
use pyo3::prelude::*;

use crate::error::Result;

/// BN254 Groth16 verifying key, mirroring snarkjs `verification_key.json` (§5).
///
/// | Field        | Type          |
/// |--------------|---------------|
/// | `n_public`   | usize (6 here)|
/// | `alpha_1`    | G1            |
/// | `beta_2`     | G2            |
/// | `gamma_2`    | G2            |
/// | `delta_2`    | G2            |
/// | `ic`         | G1[n_public+1]|
#[pyclass(module = "groth16py._groth16py")]
#[derive(Clone)]
pub struct VerifyingKey {
    pub(crate) n_public: usize,
    pub(crate) alpha_1: G1Affine,
    pub(crate) beta_2: G2Affine,
    pub(crate) gamma_2: G2Affine,
    pub(crate) delta_2: G2Affine,
    pub(crate) ic: Vec<G1Affine>,
}

#[pymethods]
impl VerifyingKey {
    /// Parse a snarkjs `verification_key.json` string (§10).
    ///
    /// Accepts `protocol` in {`"groth16"`, `"groth"`} and `curve` in {`"bn128"`,
    /// `"bn254"`} (§5, §16).
    #[staticmethod]
    pub fn from_snarkjs(_json_str: &str) -> PyResult<Self> {
        todo!("parse snarkjs VK json -> VerifyingKey (§5, §6)")
    }

    /// Parse a snarkjs VK from a file path (§10).
    #[staticmethod]
    pub fn from_snarkjs_file(_path: &str) -> PyResult<Self> {
        todo!("read file then from_snarkjs (§10)")
    }

    /// Number of public inputs (`nPublic`).
    #[getter]
    pub fn n_public(&self) -> usize {
        self.n_public
    }

    /// Emit a Solidity verifier contract from this VK (§7, §10).
    ///
    /// `style` selects the ABI: `"snarkjs"` (default, canonical
    /// `verifyProof(uint[2], uint[2][2], uint[2], uint[N])`) or `"bytes"` (websnark/tornado
    /// `verifyProof(bytes, uint256[N])`, for compat with an already-deployed verifier).
    #[pyo3(signature = (pragma = "^0.8.29", contract_name = "Verifier", style = "snarkjs"))]
    pub fn to_solidity(&self, pragma: &str, contract_name: &str, style: &str) -> PyResult<String> {
        let style = crate::solidity::Style::parse(style)?;
        Ok(crate::solidity::render(self, pragma, contract_name, style)?)
    }
}

impl VerifyingKey {
    /// Import a ceremony- or arkworks-produced VK (setup path, §8).
    pub fn from_ark(_vk: &ark_groth16::VerifyingKey<ark_bn254::Bn254>) -> Result<Self> {
        todo!("ark_groth16::VerifyingKey -> VerifyingKey (§8)")
    }

    /// Convert to an arkworks `VerifyingKey` for preparation / verification (§10).
    pub fn to_ark(&self) -> ark_groth16::VerifyingKey<ark_bn254::Bn254> {
        todo!("VerifyingKey -> ark_groth16::VerifyingKey")
    }
}
