//! Curve selection: the supported pairing curves and the per-curve glue.
//!
//! The Groth16 core (setup, prove, verify, R1CS/witness parsing) is generic over
//! [`ark_ec::pairing::Pairing`]. At the PyO3 boundary, keys carry their curve as an enum
//! ([`crate::vk::AnyVk`], [`crate::setup::AnyPk`], [`crate::verify::AnyPvk`]) and every entry
//! point dispatches on it with the [`with_curve!`](crate::with_curve) /
//! [`dispatch!`](crate::dispatch) macros below.
//!
//! **Adding a curve** is a local change in this file: a [`Curve`] variant (+ its rows in the
//! `match`es on `Curve`), an arm in each of the three macros, and an `impl CurveSpec` /
//! `impl CurveScalar` for the arkworks pairing type (proof byte encoding + snarkjs JSON codec).
//!
//! Supported curves:
//!   - `"bls12-381"` — recommended: a larger security margin than BN254. Ethereum verifies it
//!     with the EIP-2537 precompiles (live since Pectra).
//!   - `"bn254"` — the default, kept for compatibility with existing deployments (Tornado-style
//!     verifiers, the alt_bn128 precompiles). The Ethereum Foundation advised on 2026-12-06 that
//!     it be treated as insecure; prefer BLS12-381 for anything new.

use std::str::FromStr;

use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_ec::pairing::Pairing;
use ark_ff::PrimeField;
use ark_groth16::{PreparedVerifyingKey, Proof, VerifyingKey as ArkVk};
use num_bigint::BigUint;

use crate::error::{Error, Result};
use crate::setup::{AnyPk, PkData};
use crate::verify::AnyPvk;
use crate::vk::AnyVk;

/// A supported pairing curve. The Python-facing ids are [`Curve::id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    /// BN254 (a.k.a. alt_bn128 / bn128). Default, for compatibility with existing deployments.
    Bn254,
    /// BLS12-381. Recommended for new deployments.
    Bls12_381,
}

impl Curve {
    /// Every supported curve, in tag order.
    pub const ALL: [Curve; 2] = [Curve::Bn254, Curve::Bls12_381];

    /// The canonical Python-facing id: `"bn254"` | `"bls12-381"`.
    pub fn id(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn254",
            Curve::Bls12_381 => "bls12-381",
        }
    }

    /// Parse a Python-facing curve id. Only the canonical ids are accepted (case-insensitive).
    pub fn parse(s: &str) -> Result<Curve> {
        let lower = s.trim().to_ascii_lowercase();
        Curve::ALL
            .into_iter()
            .find(|c| c.id() == lower)
            .ok_or_else(|| {
                let ids: Vec<String> = Curve::ALL.iter().map(|c| format!("{:?}", c.id())).collect();
                Error::Curve(format!(
                    "unknown curve {s:?}; supported curves are {}",
                    ids.join(", ")
                ))
            })
    }

    /// One-byte tag used by the persisted key formats.
    pub fn tag(self) -> u8 {
        match self {
            Curve::Bn254 => 0,
            Curve::Bls12_381 => 1,
        }
    }

    /// Inverse of [`Curve::tag`].
    pub fn from_tag(tag: u8) -> Result<Curve> {
        Curve::ALL
            .into_iter()
            .find(|c| c.tag() == tag)
            .ok_or_else(|| Error::Curve(format!("unknown curve tag {tag} in key file")))
    }

    /// The name snarkjs writes in `verification_key.json`'s `"curve"` field.
    pub fn snarkjs_name(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn128",
            Curve::Bls12_381 => "bls12381",
        }
    }

    /// Recognise a snarkjs/other-tool curve name (`"bn128"`, `"bls12381"`, ...).
    pub fn from_snarkjs_name(s: &str) -> Option<Curve> {
        match s.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "bn128" | "bn254" | "altbn128" => Some(Curve::Bn254),
            "bls12381" => Some(Curve::Bls12_381),
            _ => None,
        }
    }

    /// The circom `--prime` name for this curve's scalar field.
    pub fn circom_prime(self) -> &'static str {
        match self {
            Curve::Bn254 => "bn128",
            Curve::Bls12_381 => "bls12381",
        }
    }

    /// The scalar-field modulus `r` (public inputs and witness values live mod `r`).
    pub fn scalar_modulus(self) -> BigUint {
        match self {
            Curve::Bn254 => <ark_bn254::Fr as PrimeField>::MODULUS.into(),
            Curve::Bls12_381 => <ark_bls12_381::Fr as PrimeField>::MODULUS.into(),
        }
    }

    /// The curve whose scalar field has modulus `p` (as found in `.r1cs` / `.wtns` headers).
    pub fn from_scalar_modulus(p: &BigUint) -> Option<Curve> {
        Curve::ALL.into_iter().find(|c| &c.scalar_modulus() == p)
    }

    /// Length in bytes of the Ethereum proof encoding returned by `prove`.
    pub fn proof_len(self) -> usize {
        match self {
            Curve::Bn254 => 256,
            Curve::Bls12_381 => crate::bls12_381::PROOF_BYTES,
        }
    }
}

impl FromStr for Curve {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Curve::parse(s)
    }
}

/// Run `$body` with the type alias `$E` bound to the arkworks pairing type of `$curve`.
///
/// ```ignore
/// with_curve!(curve, E => setup_for::<E>(r1cs))
/// ```
#[macro_export]
macro_rules! with_curve {
    ($curve:expr, $E:ident => $body:expr) => {
        match $curve {
            $crate::curve::Curve::Bn254 => {
                #[allow(dead_code)]
                type $E = ark_bn254::Bn254;
                $body
            }
            $crate::curve::Curve::Bls12_381 => {
                #[allow(dead_code)]
                type $E = ark_bls12_381::Bls12_381;
                $body
            }
        }
    };
}

/// Match a per-curve enum (`AnyVk`, `AnyPk`, `AnyPvk`, ...) and run `$body` with `$x` bound to
/// the inner value and `$E` to its pairing type.
#[macro_export]
macro_rules! dispatch {
    ($val:expr, $Enum:ident, $x:ident, $E:ident => $body:expr) => {
        match $val {
            $Enum::Bn254($x) => {
                #[allow(dead_code)]
                type $E = ark_bn254::Bn254;
                $body
            }
            $Enum::Bls12_381($x) => {
                #[allow(dead_code)]
                type $E = ark_bls12_381::Bls12_381;
                $body
            }
        }
    };
}

/// Declare a per-curve enum wrapping `$Inner<E>` for every supported curve, with `curve()`.
#[macro_export]
macro_rules! curve_enum {
    ($(#[$m:meta])* $vis:vis enum $Name:ident wraps $Inner:ident) => {
        $(#[$m])*
        $vis enum $Name {
            Bn254($Inner<ark_bn254::Bn254>),
            Bls12_381($Inner<ark_bls12_381::Bls12_381>),
        }
        impl $Name {
            /// The curve this value lives on.
            pub fn curve(&self) -> $crate::curve::Curve {
                match self {
                    $Name::Bn254(_) => $crate::curve::Curve::Bn254,
                    $Name::Bls12_381(_) => $crate::curve::Curve::Bls12_381,
                }
            }
        }
    };
}

/// Per-curve glue the generic Groth16 core needs: the Ethereum proof byte encoding, the
/// snarkjs JSON point codec, and the projections into/out of the PyO3-boundary enums.
pub trait CurveSpec: Pairing {
    /// This curve's [`Curve`] id.
    const CURVE: Curve;

    /// Encode a proof as the Ethereum `bytes` blob that `prove` returns.
    fn proof_to_bytes(proof: &Proof<Self>) -> Vec<u8>;
    /// Decode (and on-curve/subgroup-check) a proof blob accepted by `Verifier.verify`.
    fn proof_from_bytes(bytes: &[u8]) -> Result<Proof<Self>>;

    /// snarkjs JSON `[x, y, "1"]` -> checked G1 point.
    fn g1_from_snarkjs(coords: &[String]) -> Result<Self::G1Affine>;
    /// snarkjs JSON `[[x_c0, x_c1], [y_c0, y_c1], ["1", "0"]]` -> checked G2 point.
    fn g2_from_snarkjs(coords: &[Vec<String>]) -> Result<Self::G2Affine>;
    /// G1 point -> snarkjs JSON.
    fn g1_to_snarkjs(p: &Self::G1Affine) -> Vec<String>;
    /// G2 point -> snarkjs JSON.
    fn g2_to_snarkjs(p: &Self::G2Affine) -> Vec<Vec<String>>;

    /// Wrap / project the PyO3-boundary enums.
    fn wrap_vk(vk: ArkVk<Self>) -> AnyVk;
    fn vk_of(any: &AnyVk) -> Option<&ArkVk<Self>>;
    fn wrap_pk(pk: PkData<Self>) -> AnyPk;
    fn pk_of(any: &AnyPk) -> Option<&PkData<Self>>;
    fn wrap_pvk(pvk: PreparedVerifyingKey<Self>) -> AnyPvk;
    fn pvk_of(any: &AnyPvk) -> Option<&PreparedVerifyingKey<Self>>;

    /// Prove against an imported legacy websnark/snarkjs-0.1.x CRS (BN254 only).
    #[cfg(feature = "native")]
    fn prove_legacy_crs(
        _pk: &ark_groth16::ProvingKey<Self>,
        _matrices: &ark_relations::r1cs::ConstraintMatrices<Self::ScalarField>,
        _witness: &[Self::ScalarField],
    ) -> Result<Proof<Self>> {
        Err(Error::Curve(format!(
            "legacy websnark/snarkjs-0.1.x keys are BN254-only (this key is {})",
            Self::CURVE.id()
        )))
    }
}

/// Maps a scalar field back to its curve, so generic Rust helpers taking `Vec<Fr>` (e.g.
/// [`crate::prove::prove_with_witness`]) infer the curve from the field type.
pub trait CurveScalar: PrimeField {
    type Engine: CurveSpec<ScalarField = Self>;
}

impl CurveScalar for ark_bn254::Fr {
    type Engine = Bn254;
}

impl CurveScalar for ark_bls12_381::Fr {
    type Engine = Bls12_381;
}

impl CurveSpec for Bn254 {
    const CURVE: Curve = Curve::Bn254;

    fn proof_to_bytes(p: &Proof<Self>) -> Vec<u8> {
        crate::encoding::proof_to_eth_bytes(&p.a, &p.b, &p.c)
    }
    fn proof_from_bytes(bytes: &[u8]) -> Result<Proof<Self>> {
        let (a, b, c) = crate::encoding::proof_from_eth_bytes(bytes)?;
        Ok(Proof { a, b, c })
    }
    fn g1_from_snarkjs(coords: &[String]) -> Result<Self::G1Affine> {
        crate::encoding::g1_from_snarkjs(coords)
    }
    fn g2_from_snarkjs(coords: &[Vec<String>]) -> Result<Self::G2Affine> {
        crate::encoding::g2_from_snarkjs(coords)
    }
    fn g1_to_snarkjs(p: &Self::G1Affine) -> Vec<String> {
        crate::encoding::g1_to_snarkjs(p)
    }
    fn g2_to_snarkjs(p: &Self::G2Affine) -> Vec<Vec<String>> {
        crate::encoding::g2_to_snarkjs(p)
    }

    fn wrap_vk(vk: ArkVk<Self>) -> AnyVk {
        AnyVk::Bn254(vk)
    }
    fn vk_of(any: &AnyVk) -> Option<&ArkVk<Self>> {
        match any {
            AnyVk::Bn254(v) => Some(v),
            _ => None,
        }
    }
    fn wrap_pk(pk: PkData<Self>) -> AnyPk {
        AnyPk::Bn254(pk)
    }
    fn pk_of(any: &AnyPk) -> Option<&PkData<Self>> {
        match any {
            AnyPk::Bn254(v) => Some(v),
            _ => None,
        }
    }
    fn wrap_pvk(pvk: PreparedVerifyingKey<Self>) -> AnyPvk {
        AnyPvk::Bn254(pvk)
    }
    fn pvk_of(any: &AnyPvk) -> Option<&PreparedVerifyingKey<Self>> {
        match any {
            AnyPvk::Bn254(v) => Some(v),
            _ => None,
        }
    }

    #[cfg(feature = "native")]
    fn prove_legacy_crs(
        pk: &ark_groth16::ProvingKey<Self>,
        matrices: &ark_relations::r1cs::ConstraintMatrices<Self::ScalarField>,
        witness: &[Self::ScalarField],
    ) -> Result<Proof<Self>> {
        crate::websnark::prove_websnark(pk, matrices, witness)
    }
}

impl CurveSpec for Bls12_381 {
    const CURVE: Curve = Curve::Bls12_381;

    fn proof_to_bytes(p: &Proof<Self>) -> Vec<u8> {
        crate::bls12_381::proof_to_bytes(&p.a, &p.b, &p.c)
    }
    fn proof_from_bytes(bytes: &[u8]) -> Result<Proof<Self>> {
        let (a, b, c) = crate::bls12_381::proof_from_bytes(bytes)?;
        Ok(Proof { a, b, c })
    }
    fn g1_from_snarkjs(coords: &[String]) -> Result<Self::G1Affine> {
        crate::bls12_381::g1_from_snarkjs(coords)
    }
    fn g2_from_snarkjs(coords: &[Vec<String>]) -> Result<Self::G2Affine> {
        crate::bls12_381::g2_from_snarkjs(coords)
    }
    fn g1_to_snarkjs(p: &Self::G1Affine) -> Vec<String> {
        crate::bls12_381::g1_to_snarkjs(p)
    }
    fn g2_to_snarkjs(p: &Self::G2Affine) -> Vec<Vec<String>> {
        crate::bls12_381::g2_to_snarkjs(p)
    }

    fn wrap_vk(vk: ArkVk<Self>) -> AnyVk {
        AnyVk::Bls12_381(vk)
    }
    fn vk_of(any: &AnyVk) -> Option<&ArkVk<Self>> {
        match any {
            AnyVk::Bls12_381(v) => Some(v),
            _ => None,
        }
    }
    fn wrap_pk(pk: PkData<Self>) -> AnyPk {
        AnyPk::Bls12_381(pk)
    }
    fn pk_of(any: &AnyPk) -> Option<&PkData<Self>> {
        match any {
            AnyPk::Bls12_381(v) => Some(v),
            _ => None,
        }
    }
    fn wrap_pvk(pvk: PreparedVerifyingKey<Self>) -> AnyPvk {
        AnyPvk::Bls12_381(pvk)
    }
    fn pvk_of(any: &AnyPvk) -> Option<&PreparedVerifyingKey<Self>> {
        match any {
            AnyPvk::Bls12_381(v) => Some(v),
            _ => None,
        }
    }
}

/// Error for "this operation needs curve X but the key is on curve Y".
pub(crate) fn mismatch(what: &str, expected: Curve, got: Curve) -> Error {
    Error::Curve(format!(
        "{what}: curve mismatch (expected {}, got {})",
        expected.id(),
        got.id()
    ))
}

/// Reject any curve other than BN254 for the BN254-only legacy/circom-1/zkey paths.
#[cfg(feature = "native")]
pub(crate) fn require_bn254(curve: Curve, what: &str) -> Result<()> {
    if curve != Curve::Bn254 {
        return Err(Error::Curve(format!(
            "{what} is BN254-only (got curve={:?}); use setup_circom(..., curve={:?}) for {}",
            curve.id(),
            curve.id(),
            curve.id()
        )));
    }
    Ok(())
}

/// The scalar-field modulus `r` of `curve` (`"bn254"` default, or `"bls12-381"`) as a Python
/// int: public inputs and circuit signals must be `< r`.
#[pyo3::pyfunction]
#[pyo3(signature = (curve = "bn254"))]
pub fn scalar_field(curve: &str) -> pyo3::PyResult<BigUint> {
    Ok(Curve::parse(curve)?.scalar_modulus())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip() {
        for c in Curve::ALL {
            assert_eq!(Curve::parse(c.id()).unwrap(), c);
            assert_eq!(Curve::from_tag(c.tag()).unwrap(), c);
            assert_eq!(Curve::from_snarkjs_name(c.snarkjs_name()), Some(c));
            assert_eq!(Curve::from_scalar_modulus(&c.scalar_modulus()), Some(c));
        }
        assert_eq!(Curve::parse("BLS12-381").unwrap(), Curve::Bls12_381);
        let err = Curve::parse("bls12-377").unwrap_err().to_string();
        assert!(err.contains("unknown curve") && err.contains("bls12-381"), "{err}");
    }
}
