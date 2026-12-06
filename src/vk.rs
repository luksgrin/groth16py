//! `VerifyingKey`: import / export / serialize (§5, §10), for every supported curve.

use ark_bn254::Bn254;
use ark_groth16::VerifyingKey as ArkVk;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use pyo3::prelude::*;
use serde::Deserialize;

use crate::curve::{Curve, CurveSpec};
use crate::error::{Error, Result};
use crate::{curve_enum, dispatch, with_curve};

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

curve_enum!(
    /// An arkworks verifying key on one of the supported curves.
    #[derive(Clone)]
    pub enum AnyVk wraps ArkVk
);

/// Magic for the curve-tagged `VerifyingKey.save` format (`magic || curve tag || arkworks
/// uncompressed VK`). Files without it are 0.2.x saves: an untagged BN254 VK.
const VK_MAGIC: &[u8; 6] = b"g16vk2";

/// Groth16 verifying key, mirroring snarkjs `verification_key.json` (§5), on a known curve.
///
/// | Field        | Type          |
/// |--------------|---------------|
/// | `alpha_1`    | G1            |
/// | `beta_2`     | G2            |
/// | `gamma_2`    | G2            |
/// | `delta_2`    | G2            |
/// | `ic`         | G1[n_public+1]|
#[pyclass(module = "groth16py._groth16py")]
#[derive(Clone)]
pub struct VerifyingKey {
    pub(crate) inner: AnyVk,
}

#[pymethods]
impl VerifyingKey {
    /// Parse a snarkjs `verification_key.json` string (§10).
    ///
    /// Accepts `protocol` in {`"groth16"`, `"groth"`}; `curve` selects the curve: `"bn128"` /
    /// `"bn254"` / absent -> BN254, `"bls12381"` / `"bls12-381"` -> BLS12-381 (§5, §16).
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
        dispatch!(&self.inner, AnyVk, vk, _E => vk.gamma_abc_g1.len().saturating_sub(1))
    }

    /// The curve id: `"bn254"` or `"bls12-381"`.
    #[getter(curve)]
    pub fn curve_id(&self) -> &'static str {
        self.curve().id()
    }

    /// Emit a Solidity verifier contract from this VK (§7, §10).
    ///
    /// `style` selects the ABI: `"snarkjs"` (BN254 default, canonical
    /// `verifyProof(uint[2], uint[2][2], uint[2], uint[N])`) or `"bytes"` (websnark/tornado
    /// `verifyProof(bytes, uint256[N])`, for compat with an already-deployed verifier).
    /// Not implemented for BLS12-381 (use [`Self::to_vyper`]).
    #[pyo3(signature = (pragma = "^0.8.29", contract_name = "Verifier", style = None))]
    pub fn to_solidity(&self, pragma: &str, contract_name: &str, style: Option<&str>) -> PyResult<String> {
        let style = crate::solidity::Style::parse_for(style, self.curve())?;
        Ok(crate::solidity::render(self, pragma, contract_name, style)?)
    }

    /// Emit a **Vyper** (0.4.x) verifier.
    ///
    /// BN254: `style` is `"snarkjs"` (default, canonical `verifyProof(a, b, c, input)`) or
    /// `"bytes"` (websnark/tornado `verifyProof(Bytes[256], input)`), on the alt_bn128
    /// precompiles. BLS12-381: the only (and default) style is `"bytes"` —
    /// `verifyProof(proof: Bytes[512], input: uint256[N]) -> bool` on the EIP-2537 precompiles.
    /// `pragma` defaults to `~=0.4.0`. `contract_name` is used only in the header comment — a
    /// Vyper module is named by its filename.
    #[pyo3(signature = (pragma = "~=0.4.0", contract_name = "Verifier", style = None))]
    pub fn to_vyper(&self, pragma: &str, contract_name: &str, style: Option<&str>) -> PyResult<String> {
        let style = crate::solidity::Style::parse_for(style, self.curve())?;
        Ok(crate::vyper::render(self, pragma, contract_name, style)?)
    }

    /// Serialize this VK (curve tag + arkworks `CanonicalSerialize`) to a file, to pin/reproduce
    /// it across runs (§8 B2). Round-trips with [`Self::load`].
    pub fn save(&self, path: &str) -> PyResult<()> {
        let bytes = self.to_bytes()?;
        std::fs::write(path, bytes).map_err(|e| Error::Encoding(format!("VK write {path}: {e}")))?;
        Ok(())
    }

    /// Load a VK previously written by [`Self::save`] (including untagged 0.2.x files, which
    /// are BN254).
    #[staticmethod]
    pub fn load(path: &str) -> PyResult<Self> {
        let bytes =
            std::fs::read(path).map_err(|e| Error::Encoding(format!("VK read {path}: {e}")))?;
        Ok(Self::from_bytes(&bytes)?)
    }

    /// Export this VK as snarkjs `verification_key.json` (§5) — the inverse of `from_snarkjs`.
    /// `"curve"` is snarkjs's name for the curve (`"bn128"` / `"bls12381"`).
    pub fn to_json(&self) -> PyResult<String> {
        Ok(dispatch!(&self.inner, AnyVk, vk, E => vk_to_json::<E>(vk)))
    }

    fn __repr__(&self) -> String {
        format!("VerifyingKey(curve={:?}, n_public={})", self.curve().id(), self.n_public())
    }
}

fn vk_to_json<E: CurveSpec>(vk: &ArkVk<E>) -> String {
    let v = serde_json::json!({
        "protocol": "groth16",
        "curve": E::CURVE.snarkjs_name(),
        "nPublic": vk.gamma_abc_g1.len().saturating_sub(1),
        "vk_alpha_1": E::g1_to_snarkjs(&vk.alpha_g1),
        "vk_beta_2": E::g2_to_snarkjs(&vk.beta_g2),
        "vk_gamma_2": E::g2_to_snarkjs(&vk.gamma_g2),
        "vk_delta_2": E::g2_to_snarkjs(&vk.delta_g2),
        "IC": vk.gamma_abc_g1.iter().map(E::g1_to_snarkjs).collect::<Vec<_>>(),
    });
    v.to_string()
}

fn vk_from_snarkjs<E: CurveSpec>(raw: &SnarkjsVk) -> Result<ArkVk<E>> {
    let ic = raw
        .ic
        .iter()
        .map(|p| E::g1_from_snarkjs(p))
        .collect::<Result<Vec<_>>>()?;
    Ok(ArkVk {
        alpha_g1: E::g1_from_snarkjs(&raw.vk_alfa_1)?,
        beta_g2: E::g2_from_snarkjs(&raw.vk_beta_2)?,
        gamma_g2: E::g2_from_snarkjs(&raw.vk_gamma_2)?,
        delta_g2: E::g2_from_snarkjs(&raw.vk_delta_2)?,
        gamma_abc_g1: ic,
    })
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
        // Absent curve = BN254 (legacy websnark/tornado VKs carry no curve field).
        let curve = match raw.curve.as_deref() {
            None => Curve::Bn254,
            Some(name) => Curve::from_snarkjs_name(name).ok_or_else(|| {
                Error::Encoding(format!(
                    "unsupported curve {name:?} (supported: \"bn128\"/\"bn254\", \"bls12381\")"
                ))
            })?,
        };

        if raw.ic.len() != raw.n_public + 1 {
            return Err(Error::Encoding(format!(
                "IC length {} != nPublic+1 ({})",
                raw.ic.len(),
                raw.n_public + 1
            )));
        }

        let inner = with_curve!(curve, E => E::wrap_vk(vk_from_snarkjs::<E>(&raw)?));
        Ok(VerifyingKey { inner })
    }

    /// The curve this key lives on.
    pub fn curve(&self) -> Curve {
        self.inner.curve()
    }

    /// Import an arkworks/ceremony-produced VK on any supported curve (setup path, §8).
    pub fn from_ark<E: CurveSpec>(vk: &ArkVk<E>) -> Self {
        VerifyingKey {
            inner: E::wrap_vk(vk.clone()),
        }
    }

    /// Borrow the arkworks VK if this key is on curve `E`.
    pub fn as_ark<E: CurveSpec>(&self) -> Option<&ArkVk<E>> {
        E::vk_of(&self.inner)
    }

    /// The arkworks VK on curve `E`, or a curve-mismatch error.
    pub fn to_ark_as<E: CurveSpec>(&self) -> Result<ArkVk<E>> {
        self.as_ark::<E>()
            .cloned()
            .ok_or_else(|| crate::curve::mismatch("verifying key", E::CURVE, self.curve()))
    }

    /// Convert a **BN254** key to an arkworks `VerifyingKey<Bn254>` (the 0.2.x API).
    ///
    /// # Panics
    /// If the key is on another curve; use [`Self::to_ark_as`] / [`Self::as_ark`] instead.
    pub fn to_ark(&self) -> ArkVk<Bn254> {
        self.to_ark_as::<Bn254>()
            .expect("VerifyingKey::to_ark is BN254-only; use to_ark_as::<E>()")
    }

    /// Serialize as `VK_MAGIC || curve tag || arkworks uncompressed VK`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = VK_MAGIC.to_vec();
        bytes.push(self.curve().tag());
        dispatch!(&self.inner, AnyVk, vk, _E => vk.serialize_uncompressed(&mut bytes))
            .map_err(|e| Error::Encoding(format!("VK serialize: {e}")))?;
        Ok(bytes)
    }

    /// Inverse of [`Self::to_bytes`]; untagged input is read as a 0.2.x BN254 VK.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (curve, body) = match bytes.strip_prefix(VK_MAGIC.as_slice()) {
            Some(rest) if !rest.is_empty() => (Curve::from_tag(rest[0])?, &rest[1..]),
            Some(_) => return Err(Error::Encoding("VK file truncated after header".into())),
            None => (Curve::Bn254, bytes),
        };
        let inner = with_curve!(curve, E => E::wrap_vk(
            ArkVk::<E>::deserialize_uncompressed(body)
                .map_err(|e| Error::Encoding(format!("VK deserialize ({}): {e}", curve.id())))?
        ));
        Ok(VerifyingKey { inner })
    }
}
