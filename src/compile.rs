//! In-process circom compilation — pure Rust, no external tools (§9.1, `native` feature).
//!
//! Drives circom's own compiler crates (GPL, pinned git rev) to turn a `.circom` source into
//! the two artifacts the Groth16 pipeline needs (§ "do we need wasm or r1cs? both"):
//!   - `.r1cs`  — the constraint system, for [`crate::setup`].
//!   - `.wasm`  — the witness calculator, run in-process by [`crate::wasm_witness`] via wasmi.
//!
//! This is glue over circom's public API (`run_parser` → `check_types` → `build_circuit` →
//! `run_compiler` → `write_wasm`), the same flow the `circom` binary uses — not a
//! reimplementation of the compiler (§1.1). circom emits `.wasm` bytes directly in Rust (no
//! wat2wasm), and needs no protoc/clang/wasmer.

use std::path::PathBuf;

use compiler::compiler_interface::{run_compiler, write_wasm, Config};
use constraint_generation::{build_circuit, BuildConfig};
use program_structure::constants::UsefulConstants;
use type_analysis::check_types::check_types;

use crate::error::{Error, Result};

use crate::curve::Curve;

const CIRCOM_VERSION: &str = "2.2.3";

/// Compiled circuit artifacts.
pub struct Compiled {
    pub r1cs: Vec<u8>,
    pub wasm: Vec<u8>,
}

/// Compile a `.circom` file into its `.r1cs` + `.wasm` bytes over BN254's scalar field,
/// in-process (§9.1). See [`compile_for`] for other curves.
///
/// `link_libraries` are `-l` include directories (e.g. a circomlib checkout).
pub fn compile(circom_path: &str, link_libraries: Vec<PathBuf>) -> Result<Compiled> {
    compile_for(circom_path, link_libraries, Curve::Bn254)
}

/// Compile a `.circom` file over `curve`'s scalar field — the in-process equivalent of
/// `circom --prime <bn128|bls12381> --r1cs --wasm`. Both artifacts (the `.r1cs` header prime
/// and the `.wasm` calculator's arithmetic) are over that field.
///
/// Note: circuits whose constants are tied to BN254 (e.g. circomlib's MiMC, Poseidon, Pedersen,
/// BabyJubJub, `compconstant`/`aliascheck`) still *compile* for another prime but do not mean
/// the same thing there; see the README.
pub fn compile_for(circom_path: &str, link_libraries: Vec<PathBuf>, curve: Curve) -> Result<Compiled> {
    let prime_name = curve.circom_prime();
    let field = UsefulConstants::new(&prime_name.to_string()).get_p().clone();

    // 1. Parse.
    let (mut program_archive, _warnings) = parser::run_parser(
        circom_path.to_string(),
        CIRCOM_VERSION,
        link_libraries,
        &field,
        false,
    )
    .map_err(|(_files, reports)| {
        Error::Witness(format!("circom parse error ({} reports)", reports.len()))
    })?;

    // 2. Type-check.
    check_types(&mut program_archive)
        .map_err(|reports| Error::Witness(format!("circom type error ({} reports)", reports.len())))?;

    // 3. Build the constraint system (default O2, matching the `circom` binary).
    let custom_gates = program_archive.custom_gates;
    let build_config = BuildConfig {
        no_rounds: usize::MAX,
        flag_json_sub: false,
        json_substitutions: String::new(),
        flag_s: false,
        flag_f: false,
        flag_p: false,
        flag_verbose: false,
        flag_old_heuristics: false,
        inspect_constraints: false,
        prime: prime_name.to_string(),
    };
    let (constraint_writer, vcp) = build_circuit(program_archive, build_config)
        .map_err(|_| Error::Witness("circom build_circuit failed".into()))?;

    // Scratch dir for circom's file-based writers (auto-removed).
    let tmp = tempfile::tempdir()
        .map_err(|e| Error::Witness(format!("cannot create temp dir: {e}")))?;
    let r1cs_path = tmp.path().join("circuit.r1cs");

    // 4. Write the R1CS.
    constraint_writer
        .r1cs(path_str(&r1cs_path)?, custom_gates)
        .map_err(|_| Error::Witness("circom r1cs writing failed".into()))?;

    // 5. Compile to the witness-calculator circuit, then emit the .wasm.
    let circuit = run_compiler(
        vcp,
        Config {
            debug_output: false,
            produce_input_log: false,
            wat_flag: false,
            sanity_check_style: 0,
            no_asm_flag: false,
        },
        CIRCOM_VERSION,
    )
    .map_err(|_| Error::Witness("circom run_compiler failed".into()))?;

    let js_folder = tmp.path().join("js");
    let wasm_path = js_folder.join("circuit.wasm");
    write_wasm(
        &circuit,
        path_str(&js_folder)?,
        "circuit.wasm",
        path_str(&wasm_path)?,
    )
    .map_err(|_| Error::Witness("circom write_wasm failed".into()))?;

    let r1cs = std::fs::read(&r1cs_path)
        .map_err(|e| Error::Witness(format!("reading emitted r1cs: {e}")))?;
    // circom's `produce_wasm` writes WAT text; assemble it to binary wasm exactly as circom's
    // own `wat_to_wasm` does (wast: parse -> module.encode), so wasmi can load it.
    let wat_text = std::fs::read_to_string(&wasm_path)
        .map_err(|e| Error::Witness(format!("reading emitted wat: {e}")))?;
    let wasm = wat_to_wasm(&wat_text)?;

    Ok(Compiled { r1cs, wasm })
}

/// Assemble circom's WAT text into binary wasm (mirrors circom's `wat_to_wasm`).
fn wat_to_wasm(wat_text: &str) -> Result<Vec<u8>> {
    use wast::parser::{self, ParseBuffer};
    use wast::Wat;

    let buf = ParseBuffer::new(wat_text)
        .map_err(|e| Error::Witness(format!("WAT parse buffer: {e}")))?;
    let mut wat = parser::parse::<Wat>(&buf)
        .map_err(|e| Error::Witness(format!("parsing WAT: {e}")))?;
    wat.module
        .encode()
        .map_err(|e| Error::Witness(format!("encoding wasm: {e}")))
}

fn path_str(p: &std::path::Path) -> Result<&str> {
    p.to_str()
        .ok_or_else(|| Error::Witness("non-UTF-8 temp path".into()))
}
