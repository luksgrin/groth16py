//! `VerifyingKey`: import / export / serialize (§5, §10).

use ark_bn254::{Bn254, G1Affine, G2Affine};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use pyo3::prelude::*;
use serde::Deserialize;

use crate::encoding::{g1_from_snarkjs, g2_from_snarkjs};
use crate::error::{Error, Result};

/// snarkjs `verification_key.json` shape (§5). Unknown fields (e.g. `vk_alfabeta_12`) are
/// ignored.
#[derive(Deserialize)]
struct SnarkjsVk {
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(rename = "nPublic")]
    n_public: usize,
    // Legacy tornado/websnark spells it `vk_alfa_1`; modern snarkjs spells it `vk_alpha_1`.
    #[serde(alias = "vk_alpha_1")]
    vk_alfa_1: Vec<String>,
    vk_beta_2: Vec<Vec<String>>,
    vk_gamma_2: Vec<Vec<String>>,
    vk_delta_2: Vec<Vec<String>>,
    #[serde(rename = "IC")]
    ic: Vec<Vec<String>>,
}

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
    /// `"bn254"`, absent} (§5, §16).
    #[staticmethod]
    pub fn from_snarkjs(json_str: &str) -> PyResult<Self> {
        Ok(Self::parse_snarkjs(json_str)?)
    }

    /// Parse a snarkjs VK from a file path (§10).
    #[staticmethod]
    pub fn from_snarkjs_file(path: &str) -> PyResult<Self> {
        let json = std::fs::read_to_string(path)
            .map_err(|e| Error::Encoding(format!("cannot read {path}: {e}")))?;
        Ok(Self::parse_snarkjs(&json)?)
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

    /// Emit a **Vyper** verifier (the Vyper 0.4.x counterpart of [`Self::to_solidity`]). `style`
    /// is `"snarkjs"` (canonical `verifyProof(a, b, c, input)`) or `"bytes"` (websnark/tornado
    /// `verifyProof(Bytes[256], input)`). `pragma` defaults to `~=0.4.0` (0.4.x). `contract_name`
    /// is used only in the header comment — a Vyper module is named by its filename.
    #[pyo3(signature = (pragma = "~=0.4.0", contract_name = "Verifier", style = "snarkjs"))]
    pub fn to_vyper(&self, pragma: &str, contract_name: &str, style: &str) -> PyResult<String> {
        let style = crate::solidity::Style::parse(style)?;
        Ok(crate::vyper::render(self, pragma, contract_name, style)?)
    }

    /// Serialize this VK to a file (arkworks `CanonicalSerialize`), to pin/reproduce it across
    /// runs (§8 B2). Round-trips with [`Self::load`].
    pub fn save(&self, path: &str) -> PyResult<()> {
        let mut bytes = Vec::new();
        self.to_ark()
            .serialize_uncompressed(&mut bytes)
            .map_err(|e| Error::Encoding(format!("VK serialize: {e}")))?;
        std::fs::write(path, bytes).map_err(|e| Error::Encoding(format!("VK write {path}: {e}")))?;
        Ok(())
    }

    /// Load a VK previously written by [`Self::save`].
    #[staticmethod]
    pub fn load(path: &str) -> PyResult<Self> {
        let bytes =
            std::fs::read(path).map_err(|e| Error::Encoding(format!("VK read {path}: {e}")))?;
        let ark = ark_groth16::VerifyingKey::<Bn254>::deserialize_uncompressed(&bytes[..])
            .map_err(|e| Error::Encoding(format!("VK deserialize: {e}")))?;
        Ok(VerifyingKey::from_ark(&ark))
    }

    /// Export this VK as snarkjs `verification_key.json` (§5) — the inverse of `from_snarkjs`.
    pub fn to_json(&self) -> PyResult<String> {
        use crate::encoding::{g1_to_snarkjs, g2_to_snarkjs};
        let v = serde_json::json!({
            "protocol": "groth16",
            "curve": "bn128",
            "nPublic": self.n_public,
            "vk_alpha_1": g1_to_snarkjs(&self.alpha_1),
            "vk_beta_2": g2_to_snarkjs(&self.beta_2),
            "vk_gamma_2": g2_to_snarkjs(&self.gamma_2),
            "vk_delta_2": g2_to_snarkjs(&self.delta_2),
            "IC": self.ic.iter().map(g1_to_snarkjs).collect::<Vec<_>>(),
        });
        Ok(v.to_string())
    }
}

impl VerifyingKey {
    fn parse_snarkjs(json_str: &str) -> Result<Self> {
        let raw: SnarkjsVk = serde_json::from_str(json_str)
            .map_err(|e| Error::Encoding(format!("invalid snarkjs VK JSON: {e}")))?;

        // Accept both the legacy "groth" and modern "groth16" protocol strings (§16).
        match raw.protocol.as_deref() {
            None | Some("groth16") | Some("groth") => {}
            Some(other) => {
                return Err(Error::Encoding(format!(
                    "unsupported protocol {other:?} (expected \"groth16\" or \"groth\")"
                )))
            }
        }
        // BN254 only in v1 (§3 non-goals).
        match raw.curve.as_deref() {
            None | Some("bn128") | Some("bn254") | Some("BN254") | Some("BN128") => {}
            Some(other) => {
                return Err(Error::Encoding(format!(
                    "unsupported curve {other:?} (v1 is BN254 only)"
                )))
            }
        }

        if raw.ic.len() != raw.n_public + 1 {
            return Err(Error::Encoding(format!(
                "IC length {} != nPublic+1 ({})",
                raw.ic.len(),
                raw.n_public + 1
            )));
        }

        let ic = raw
            .ic
            .iter()
            .map(|p| g1_from_snarkjs(p))
            .collect::<Result<Vec<_>>>()?;

        Ok(VerifyingKey {
            n_public: raw.n_public,
            alpha_1: g1_from_snarkjs(&raw.vk_alfa_1)?,
            beta_2: g2_from_snarkjs(&raw.vk_beta_2)?,
            gamma_2: g2_from_snarkjs(&raw.vk_gamma_2)?,
            delta_2: g2_from_snarkjs(&raw.vk_delta_2)?,
            ic,
        })
    }

    /// Import an arkworks/ceremony-produced VK (setup path, §8).
    pub fn from_ark(vk: &ark_groth16::VerifyingKey<Bn254>) -> Self {
        VerifyingKey {
            n_public: vk.gamma_abc_g1.len().saturating_sub(1),
            alpha_1: vk.alpha_g1,
            beta_2: vk.beta_g2,
            gamma_2: vk.gamma_g2,
            delta_2: vk.delta_g2,
            ic: vk.gamma_abc_g1.clone(),
        }
    }

    /// Convert to an arkworks `VerifyingKey` for preparation / verification (§10).
    pub fn to_ark(&self) -> ark_groth16::VerifyingKey<Bn254> {
        ark_groth16::VerifyingKey {
            alpha_g1: self.alpha_1,
            beta_g2: self.beta_2,
            gamma_g2: self.gamma_2,
            delta_g2: self.delta_2,
            gamma_abc_g1: self.ic.clone(),
        }
    }
}
