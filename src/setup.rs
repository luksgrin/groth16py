//! Setup: local single-party parameter generation + ceremony import (§8, §10).

use ark_bn254::Bn254;
use ark_groth16::{Groth16, ProvingKey as ArkProvingKey};
use pyo3::prelude::*;

use crate::error::{Error, Result};
use crate::r1cs::{read_r1cs, R1cs, R1csCircuit};
use crate::vk::VerifyingKey;

/// How a [`ProvingKey`] proves — which QAP reduction + where the constraints come from (§8).
pub(crate) enum ProvingSource {
    /// Native single-party setup: prove via `LibsnarkReduction` + the R1CS synthesizer.
    Native(R1cs),
    /// Imported snarkjs ceremony `.zkey`: prove via `CircomReduction` + these matrices (§8).
    #[cfg(feature = "native")]
    Ceremony(Box<ark_relations::r1cs::ConstraintMatrices<ark_bn254::Fr>>),
    /// Imported legacy websnark/snarkjs-0.1.x key: prove via the manual g=7/g=5 prover
    /// ([`crate::websnark`]), which auto-detects the CRS's FFT domain.
    #[cfg(feature = "native")]
    Legacy(Box<ark_relations::r1cs::ConstraintMatrices<ark_bn254::Fr>>),
}

/// A Groth16 proving key, opaque across the FFI (§4, §10).
///
/// Holds the `ark_groth16::ProvingKey<Bn254>` plus how to prove with it (`ProvingSource`):
/// native single-party setup (carries the R1CS) or an imported ceremony CRS (carries the
/// matrices). When produced by `setup_circom` / `import_zkey(..., circom)`, it also carries
/// the circuit's `.wasm` witness calculator so `prove(pk, inputs)` needs nothing else.
#[pyclass(module = "groth16py._groth16py")]
pub struct ProvingKey {
    pub(crate) pk: ArkProvingKey<Bn254>,
    pub(crate) wasm: Option<Vec<u8>>,
    pub(crate) source: ProvingSource,
}

/// Persistence (§8 B1): save/reload a proving key across process runs without recompiling.
#[cfg(feature = "native")]
#[pymethods]
impl ProvingKey {
    /// Serialize this proving key (CRS + `.wasm` + constraints) to `path`.
    pub fn save(&self, path: &str) -> PyResult<()> {
        Ok(crate::persist::save_pk(self, path)?)
    }

    /// Load a proving key previously written by `save`.
    #[staticmethod]
    pub fn load(path: &str) -> PyResult<Self> {
        Ok(crate::persist::load_pk(path)?)
    }
}

/// Native single-party Groth16 setup over an in-memory [`R1cs`] (§8). Pure Rust.
pub fn setup_from_r1cs(r1cs: R1cs) -> Result<(ProvingKey, VerifyingKey)> {
    setup_inner(r1cs, None)
}

fn setup_inner(r1cs: R1cs, wasm: Option<Vec<u8>>) -> Result<(ProvingKey, VerifyingKey)> {
    let circuit = R1csCircuit {
        r1cs: r1cs.clone(),
        witness: None,
    };
    // Secure RNG per §14 — never a fixed seed.
    let mut rng = rand::thread_rng();
    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(circuit, &mut rng)
        .map_err(|e| Error::Setup(format!("parameter generation failed: {e}")))?;
    let vk = VerifyingKey::from_ark(&pk.vk);
    Ok((
        ProvingKey {
            pk,
            wasm,
            source: ProvingSource::Native(r1cs),
        },
        vk,
    ))
}

/// Native single-party Groth16 setup over a modern circom `.r1cs` (§8).
///
/// **UNSAFE FOR PRODUCTION FUNDS** — single-party setup leaks toxic waste (§8, §14).
/// Import ceremony output for real deployments. Requires a modern `.r1cs` (read purely in
/// Rust via [`crate::r1cs`], no wasmer); legacy `withdraw.json` is unsupported (§8).
///
/// Returns `(ProvingKey, VerifyingKey)`. Seeds the RNG from a secure source (§14).
#[pyfunction]
pub fn setup(py: Python<'_>, r1cs_path: &str) -> PyResult<(ProvingKey, VerifyingKey)> {
    let r1cs = read_r1cs(r1cs_path)?;
    Ok(py.allow_threads(|| setup_from_r1cs(r1cs))?)
}

/// In-process setup straight from a `.circom` source (§8, `native` feature).
///
/// Compiles the circuit (circom compiler crates) to `.r1cs` + `.wasm`, generates the Groth16
/// parameters from the R1CS, and stores the `.wasm` in the returned `ProvingKey` so
/// `prove(pk, inputs)` can compute the witness in-process. Same single-party / toxic-waste
/// caveat as `setup` (§8, §14). `link_libraries` are `-l` include dirs (e.g. circomlib).
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (circom_path, link_libraries = Vec::new()))]
pub fn setup_circom(
    py: Python<'_>,
    circom_path: &str,
    link_libraries: Vec<String>,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    let links = link_libraries.into_iter().map(std::path::PathBuf::from).collect();
    let compiled = crate::compile::compile(circom_path, links)?;
    Ok(py.allow_threads(|| -> Result<_> {
        let r1cs = crate::r1cs::parse_r1cs(&compiled.r1cs)?;
        setup_inner(r1cs, Some(compiled.wasm))
    })?)
}

/// Import a snarkjs Groth16 ceremony `.zkey` — **the production path** (§8, `native` feature).
///
/// Parses the ceremony CRS + verifying key, so proving with the returned `ProvingKey` yields
/// proofs that verify under the ceremony VK (unlike single-party `setup`/`setup_circom`, which
/// leak toxic waste). Optionally compile `circom_path` too, so the key carries the `.wasm` and
/// `prove(pk, inputs)` works in-process; otherwise prove from a witness via `prove_wtns`. The
/// circuit must be the *same* one the zkey was generated from (matching wire order).
#[cfg(feature = "native")]
#[pyfunction]
#[pyo3(signature = (zkey_path, circom_path = None, link_libraries = Vec::new()))]
pub fn import_zkey(
    py: Python<'_>,
    zkey_path: &str,
    circom_path: Option<&str>,
    link_libraries: Vec<String>,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    let zkey_bytes =
        std::fs::read(zkey_path).map_err(|e| Error::Setup(format!("cannot read {zkey_path}: {e}")))?;
    let wasm = match circom_path {
        Some(p) => {
            let links = link_libraries.into_iter().map(std::path::PathBuf::from).collect();
            Some(crate::compile::compile(p, links)?.wasm)
        }
        None => None,
    };
    Ok(py.allow_threads(|| -> Result<_> {
        let (pk, matrices) = crate::zkey::read_zkey(&zkey_bytes)?;
        let vk = VerifyingKey::from_ark(&pk.vk);
        Ok((
            ProvingKey {
                pk,
                wasm,
                source: ProvingSource::Ceremony(Box::new(matrices)),
            },
            vk,
        ))
    })?)
}

/// Import a legacy snarkjs 0.1.x `"groth"` proving key (JSON, `[x,y,z]` projective, standard-form
/// decimals) + its verification key (§8, `native` feature). Returns a `ProvingKey` (no `.wasm`);
/// prove via `prove_wtns` with a legacy-order witness (`.wtns`). The prover auto-detects the
/// CRS's FFT domain (snarkjs g=5 vs websnark g=7), so proofs verify under the key's own VK.
///
/// NOTE: this is a *self-consistent* import — a proof verifies against the imported key's VK. To
/// target the **already-deployed** Tornado verifier (a different, orphaned setup), use
/// `import_websnark_pk` with the deployed `.bin`.
#[cfg(feature = "native")]
#[pyfunction]
pub fn import_snarkjs_pk(
    py: Python<'_>,
    pk_json_path: &str,
    vk_json_path: &str,
) -> PyResult<(ProvingKey, VerifyingKey)> {
    let pk_json = std::fs::read_to_string(pk_json_path)
        .map_err(|e| Error::Setup(format!("cannot read {pk_json_path}: {e}")))?;
    let vk_json = std::fs::read_to_string(vk_json_path)
        .map_err(|e| Error::Setup(format!("cannot read {vk_json_path}: {e}")))?;
    Ok(py.allow_threads(|| -> Result<_> {
        let (pk, matrices) = crate::legacy::import_legacy_pk(&pk_json, &vk_json)?;
        let vk = VerifyingKey::from_ark(&pk.vk);
        Ok((
            ProvingKey {
                pk,
                wasm: None,
                source: ProvingSource::Legacy(Box::new(matrices)),
            },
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
#[cfg(feature = "native")]
#[pyfunction]
pub fn import_websnark_pk(
    py: Python<'_>,
    bin_path: &str,
    vk_json_path: &str,
    circuit_json_path: &str,
) -> PyResult<(ProvingKey, VerifyingKey)> {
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
            ProvingKey {
                pk,
                wasm: None,
                source: ProvingSource::Legacy(Box::new(matrices)),
            },
            vk,
        ))
    })?)
}
