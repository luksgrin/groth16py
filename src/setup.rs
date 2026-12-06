//! Setup: local single-party parameter generation + ceremony import (§8, §10).

use ark_ec::pairing::Pairing;
use ark_groth16::{Groth16, ProvingKey as ArkProvingKey};
use pyo3::prelude::*;

use crate::circom_reduction::CircomReduction;
use crate::curve::{Curve, CurveScalar, CurveSpec};
use crate::error::{Error, Result};
use crate::r1cs::{R1cs, R1csCircuit};
use crate::vk::VerifyingKey;
use crate::{curve_enum, with_curve};

/// How a proving key proves — which QAP reduction + where the constraints come from (§8).
pub(crate) enum ProvingSource<F: ark_ff::Field> {
    /// Native single-party setup made by groth16py **< 0.4**: parameters (H query) in arkworks'
    /// `LibsnarkReduction` basis; prove via that reduction + the R1CS synthesizer. Still loads
    /// and proves, but cannot be exported as a `.zkey` (snarkjs-compatible provers use the
    /// circom basis and would produce invalid proofs with it). Only `ProvingKey.load` creates it.
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    Native(R1cs<F>),
    /// Native single-party setup made by groth16py **>= 0.4**: parameters in the snarkjs/circom
    /// basis ([`crate::circom_reduction::CircomReduction`]); prove via that reduction + the R1CS
    /// synthesizer. Exportable as a `.zkey`.
    NativeCircom(R1cs<F>),
    /// Imported snarkjs ceremony `.zkey`: prove via `CircomReduction` + these matrices (§8).
    /// `mpc` keeps the zkey's raw contributions section (10) so a re-export reproduces it;
    /// `None` for keys saved by groth16py < 0.4.
    #[cfg(feature = "native")]
    Ceremony {
        matrices: Box<crate::r1cs::ConstraintMatrices<F>>,
        mpc: Option<Vec<u8>>,
    },
    /// Imported legacy websnark/snarkjs-0.1.x key (BN254 only): prove via the manual g=7/g=5
    /// prover ([`crate::websnark`]), which auto-detects the CRS's FFT domain.
    #[cfg(feature = "native")]
    Legacy(Box<crate::r1cs::ConstraintMatrices<F>>),
}

/// The curve-specific contents of a [`ProvingKey`]: the arkworks CRS, the optional circom
/// `.wasm` witness calculator, and how to prove (`ProvingSource`).
pub struct PkData<E: Pairing> {
    pub(crate) pk: ArkProvingKey<E>,
    // Read only by `prove(pk, inputs)` / persistence, which need the `native` feature.
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    pub(crate) wasm: Option<Vec<u8>>,
    pub(crate) source: ProvingSource<E::ScalarField>,
}

curve_enum!(
    /// A proving key on one of the supported curves.
    pub enum AnyPk wraps PkData
);

/// A Groth16 proving key, opaque across the FFI (§4, §10).
///
/// Holds an `ark_groth16::ProvingKey<E>` for its curve plus how to prove with it: native
/// single-party setup (carries the R1CS) or an imported ceremony CRS (carries the matrices).
/// When produced by `setup_circom` / `import_zkey(..., circom)`, it also carries the circuit's
/// `.wasm` witness calculator so `prove(pk, inputs)` needs nothing else.
#[pyclass(module = "groth16py._groth16py")]
pub struct ProvingKey {
    pub(crate) inner: AnyPk,
}

impl ProvingKey {
    /// The curve this key lives on.
    pub fn curve(&self) -> Curve {
        self.inner.curve()
    }

    /// Wrap curve-specific key data.
    pub(crate) fn new<E: CurveSpec>(pk: ArkProvingKey<E>, wasm: Option<Vec<u8>>, source: ProvingSource<E::ScalarField>) -> Self {
        ProvingKey {
            inner: E::wrap_pk(PkData { pk, wasm, source }),
        }
    }
}

#[pymethods]
impl ProvingKey {
    /// The curve id: `"bn254"` or `"bls12-381"`.
    #[getter(curve)]
    pub fn curve_id(&self) -> &'static str {
        self.curve().id()
    }

    fn __repr__(&self) -> String {
        format!("ProvingKey(curve={:?})", self.curve().id())
    }

    /// Whether `export_zkey` can write this key as a snarkjs `.zkey` that snarkjs, rapidsnark
    /// and groth16-zorch prove correctly with: `True` for keys from `setup` / `setup_circom`
    /// made by groth16py >= 0.4 and for `import_zkey` keys; `False` for native keys saved by
    /// groth16py < 0.4 (different QAP basis) and legacy websnark/snarkjs-0.1.x keys.
    #[getter]
    pub fn zkey_exportable(&self) -> bool {
        crate::dispatch!(&self.inner, AnyPk, data, _E => {
            crate::zkey_export::not_exportable_reason(data).is_none()
        })
    }

    // Persistence (§8 B1): save/reload a proving key across process runs without recompiling.

    /// Serialize this proving key (curve tag + CRS + `.wasm` + constraints) to `path`.
    #[cfg(feature = "native")]
    pub fn save(&self, path: &str) -> PyResult<()> {
        Ok(crate::persist::save_pk(self, path)?)
    }

    /// Load a proving key previously written by `save` (0.2.x files load as BN254).
    #[cfg(feature = "native")]
    #[staticmethod]
    pub fn load(path: &str) -> PyResult<Self> {
        Ok(crate::persist::load_pk(path)?)
    }
}

/// Native single-party Groth16 setup over an in-memory [`R1cs`] (§8). Pure Rust. The curve is
/// the one whose scalar field the R1CS is over (`R1cs<ark_bn254::Fr>` -> BN254, ...).
pub fn setup_from_r1cs<F: CurveScalar>(r1cs: R1cs<F>) -> Result<(ProvingKey, VerifyingKey)> {
    setup_inner::<F::Engine>(r1cs, None)
}

pub(crate) fn setup_inner<E: CurveSpec>(
    r1cs: R1cs<E::ScalarField>,
    wasm: Option<Vec<u8>>,
) -> Result<(ProvingKey, VerifyingKey)> {
    let circuit = R1csCircuit {
        r1cs: r1cs.clone(),
        witness: None,
    };
    // Secure RNG per §14 — never a fixed seed. The parameters are generated in the snarkjs/
    // circom QAP basis (since 0.4), so the key can also be exported as a `.zkey` and proven by
    // snarkjs, rapidsnark or groth16-zorch (see `crate::circom_reduction`).
    let mut rng = rand::thread_rng();
    let pk = Groth16::<E, CircomReduction>::generate_random_parameters_with_reduction(circuit, &mut rng)
        .map_err(|e| Error::Setup(format!("parameter generation failed: {e}")))?;
    let vk = VerifyingKey::from_ark(&pk.vk);
    Ok((ProvingKey::new::<E>(pk, wasm, ProvingSource::NativeCircom(r1cs)), vk))
}

/// Native single-party Groth16 setup over a modern circom `.r1cs` (§8).
///
/// **UNSAFE FOR PRODUCTION FUNDS** — single-party setup leaks toxic waste (§8, §14).
/// Import ceremony output for real deployments. Requires a modern `.r1cs` (read purely in
/// Rust via [`crate::r1cs`], no wasmer); legacy `withdraw.json` is unsupported (§8).
///
/// `curve` (`"bn254"` default, or `"bls12-381"`) must match the prime the `.r1cs` was compiled
/// for (`circom --prime bn128|bls12381`); a mismatch raises `ValueError`.
///
/// Returns `(ProvingKey, VerifyingKey)`. Seeds the RNG from a secure source (§14).
#[pyfunction]
#[pyo3(signature = (r1cs_path, curve = "bn254"))]
pub fn setup(py: Python<'_>, r1cs_path: &str, curve: &str) -> PyResult<(ProvingKey, VerifyingKey)> {
    let curve = Curve::parse(curve)?;
    let bytes = std::fs::read(r1cs_path)
        .map_err(|e| Error::Setup(format!("cannot read {r1cs_path}: {e}")))?;
    Ok(py.allow_threads(|| {
        with_curve!(curve, E => {
            let r1cs = crate::r1cs::parse_r1cs_as::<<E as Pairing>::ScalarField>(&bytes)?;
            setup_inner::<E>(r1cs, None)
        })
    })?)
}

/// In-process setup straight from a `.circom` source (§8, `native` feature).
///
/// Compiles the circuit (circom compiler crates) to `.r1cs` + `.wasm`, generates the Groth16
/// parameters from the R1CS, and stores the `.wasm` in the returned `ProvingKey` so
/// `prove(pk, inputs)` can compute the witness in-process. Same single-party / toxic-waste
/// caveat as `setup` (§8, §14). `link_libraries` are `-l` include dirs (e.g. circomlib).
///
/// `curve` (`"bn254"` default, or `"bls12-381"`) selects both the circom prime the circuit is
/// compiled over and the pairing curve of the keys.
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (circom_path, link_libraries = Vec::new(), curve = "bn254"))]
pub fn setup_circom(
    py: Python<'_>,
    circom_path: &str,
    link_libraries: Vec<String>,
    curve: &str,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    let curve = Curve::parse(curve)?;
    let links = link_libraries.into_iter().map(std::path::PathBuf::from).collect();
    let compiled = crate::compile::compile_for(circom_path, links, curve)?;
    Ok(py.allow_threads(|| -> Result<_> {
        with_curve!(curve, E => {
            let r1cs = crate::r1cs::parse_r1cs_as::<<E as Pairing>::ScalarField>(&compiled.r1cs)?;
            setup_inner::<E>(r1cs, Some(compiled.wasm))
        })
    })?)
}

/// Import a snarkjs Groth16 ceremony `.zkey` — **the production path** (§8, `native` feature).
///
/// Parses the ceremony CRS + verifying key, so proving with the returned `ProvingKey` yields
/// proofs that verify under the ceremony VK (unlike single-party `setup`/`setup_circom`, which
/// leak toxic waste). Optionally compile `circom_path` too, so the key carries the `.wasm` and
/// `prove(pk, inputs)` works in-process; otherwise prove from a witness via `prove_wtns`. The
/// circuit must be the *same* one the zkey was generated from (matching wire order).
///
/// BN254 only: `curve` must be `"bn254"`, and a zkey for another curve is rejected.
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (zkey_path, circom_path = None, link_libraries = Vec::new(), curve = "bn254"))]
pub fn import_zkey(
    py: Python<'_>,
    zkey_path: &str,
    circom_path: Option<&str>,
    link_libraries: Vec<String>,
    curve: &str,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    crate::curve::require_bn254(Curve::parse(curve)?, "import_zkey")?;
    let zkey_bytes =
        std::fs::read(zkey_path).map_err(|e| Error::Setup(format!("cannot read {zkey_path}: {e}")))?;
    let wasm = match circom_path {
        Some(p) => {
            let links = link_libraries.into_iter().map(std::path::PathBuf::from).collect();
            Some(crate::compile::compile(p, links)?.wasm)
        }
        None => None,
    };
    Ok(py.allow_threads(|| proving_key_from_zkey(&zkey_bytes, wasm))?)
}

/// Build a (BN254) [`ProvingKey`] + [`VerifyingKey`] from the bytes of a snarkjs `.zkey`, with
/// an optional circuit `.wasm` for in-process witness generation. The Rust core of
/// [`import_zkey`].
#[cfg(feature = "native")]
pub fn proving_key_from_zkey(zkey_bytes: &[u8], wasm: Option<Vec<u8>>) -> Result<(ProvingKey, VerifyingKey)> {
    let (pk, matrices, mpc) = crate::zkey::read_zkey_full(zkey_bytes)?;
    let vk = VerifyingKey::from_ark(&pk.vk);
    let source = ProvingSource::Ceremony {
        matrices: Box::new(matrices),
        mpc,
    };
    Ok((ProvingKey::new::<ark_bn254::Bn254>(pk, wasm, source), vk))
}

/// Import a legacy snarkjs 0.1.x `"groth"` proving key (JSON, `[x,y,z]` projective, standard-form
/// decimals) + its verification key (§8, `native` feature). Returns a `ProvingKey` (no `.wasm`);
/// prove via `prove_wtns` with a legacy-order witness (`.wtns`). The prover auto-detects the
/// CRS's FFT domain (snarkjs g=5 vs websnark g=7), so proofs verify under the key's own VK.
///
/// NOTE: this is a *self-consistent* import — a proof verifies against the imported key's VK. To
/// target the **already-deployed** Tornado verifier (a different, orphaned setup), use
/// `import_websnark_pk` with the deployed `.bin`.
///
/// BN254 only (`curve` must be `"bn254"`).
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (pk_json_path, vk_json_path, curve = "bn254"))]
pub fn import_snarkjs_pk(
    py: Python<'_>,
    pk_json_path: &str,
    vk_json_path: &str,
    curve: &str,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    crate::curve::require_bn254(Curve::parse(curve)?, "import_snarkjs_pk")?;
    let pk_json = std::fs::read_to_string(pk_json_path)
        .map_err(|e| Error::Setup(format!("cannot read {pk_json_path}: {e}")))?;
    let vk_json = std::fs::read_to_string(vk_json_path)
        .map_err(|e| Error::Setup(format!("cannot read {vk_json_path}: {e}")))?;
    Ok(py.allow_threads(|| -> Result<_> {
        let (pk, matrices) = crate::legacy::import_legacy_pk(&pk_json, &vk_json)?;
        let vk = VerifyingKey::from_ark(&pk.vk);
        Ok((
            ProvingKey::new::<ark_bn254::Bn254>(pk, None, ProvingSource::Legacy(Box::new(matrices))),
            vk,
        ))
    })?)
}

/// Import the **deployed** websnark binary proving key (`withdraw_proving_key.bin`) — the
/// setup the on-chain verifier was generated from (§8, `native` feature). Field elements are in
/// Montgomery form; the point-at-infinity is encoded as `(0, 1)`. Needs the deployed VK JSON
/// (for the verifying key) and the circuit JSON (`withdraw.json`, for the setup-independent
/// constraint matrices).
///
/// Proofs generated from this key (via `prove_wtns` with a legacy-order witness) **verify
/// against the already-deployed verifier — no redeploy**. This is the Tornado Mode-A path
/// (validated on-chain). Proving uses the websnark g=7 domain (see `crate::websnark`), since
/// websnark's FFT root of unity differs from arkworks'.
///
/// BN254 only (`curve` must be `"bn254"`).
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (bin_path, vk_json_path, circuit_json_path, curve = "bn254"))]
pub fn import_websnark_pk(
    py: Python<'_>,
    bin_path: &str,
    vk_json_path: &str,
    circuit_json_path: &str,
    curve: &str,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    crate::curve::require_bn254(Curve::parse(curve)?, "import_websnark_pk")?;
    let bin = std::fs::read(bin_path)
        .map_err(|e| Error::Setup(format!("cannot read {bin_path}: {e}")))?;
    let vk_json = std::fs::read_to_string(vk_json_path)
        .map_err(|e| Error::Setup(format!("cannot read {vk_json_path}: {e}")))?;
    let circuit_json = std::fs::read_to_string(circuit_json_path)
        .map_err(|e| Error::Setup(format!("cannot read {circuit_json_path}: {e}")))?;
    Ok(py.allow_threads(|| -> Result<_> {
        let (pk, matrices) = crate::legacy::import_websnark_bin(&bin, &vk_json, &circuit_json)?;
        let vk = VerifyingKey::from_ark(&pk.vk);
        Ok((
            ProvingKey::new::<ark_bn254::Bn254>(pk, None, ProvingSource::Legacy(Box::new(matrices))),
            vk,
        ))
    })?)
}
