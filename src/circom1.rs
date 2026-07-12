//! Legacy **circom-1** witness generation in pure Rust (§9.2, A2, `native` feature).
//!
//! The Tornado-era `withdraw.json` is a circom-1 compiled circuit whose templates are JS code
//! strings (see [`crate::legacy`]); nothing in the circom-2 `.wasm`/`wasmi` path can run them.
//! We execute the legacy witness calculator in [`boa_engine`], a pure-Rust JS engine — no Node,
//! no V8 — via the self-contained harness in `circom1_witness.js`. This closes the last gap for
//! a fully Node-free legacy (Mode-A) prover: `circuit.json` + inputs -> witness, in-process.

use ark_bn254::Fr;
use boa_engine::{js_string, Context, JsString, JsValue, Source};

use crate::encoding::fr_from_dec_str;
use crate::error::{Error, Result};

/// The witness-calculator harness (bigInt shim + `RTCtx` + driver), run inside boa.
const HARNESS: &str = include_str!("circom1_witness.js");

/// circom-1 witness computation cascades deeply (`setSignal` -> `triggerComponent` -> template
/// -> `setSignal` ...): a Merkle+Pedersen circuit recurses far past boa's default limits, and
/// each JS frame costs several native ones. So we raise boa's recursion limit and run on a
/// dedicated thread with a large native stack.
const JS_RECURSION_LIMIT: usize = 1 << 16;
const NATIVE_STACK_BYTES: usize = 1 << 30; // 1 GiB — deep JS recursion -> deep Rust frames.

/// Run the legacy circom-1 witness calculator over `circuit_json` (the compiled `withdraw.json`)
/// with `inputs_json` (a JSON object `{ signal: decimalString | nested-arrays }`), returning the
/// full witness assignment (`nVars` field elements, index 0 == `1`).
pub fn witness_from_circom1(circuit_json: &str, inputs_json: &str) -> Result<Vec<Fr>> {
    // boa's `Context` is not `Send`, so build + run it entirely inside the worker thread; only
    // the owned `String`s go in and the witness (as decimal strings) comes back.
    let circuit_json = circuit_json.to_owned();
    let inputs_json = inputs_json.to_owned();
    let handle = std::thread::Builder::new()
        .stack_size(NATIVE_STACK_BYTES)
        .spawn(move || -> Result<Vec<String>> {
            let mut ctx = Context::default();
            // "maximum call stack length" is the VM frame-count limit; deep-recursion count is a
            // separate limit. Raise both (bounded by the 1 GiB native stack of this thread).
            ctx.runtime_limits_mut().set_stack_size_limit(JS_RECURSION_LIMIT);
            ctx.runtime_limits_mut().set_recursion_limit(JS_RECURSION_LIMIT);

            // Load the harness (defines `calculateWitnessJSON`, `bigInt`, `RTCtx`, ...).
            ctx.eval(Source::from_bytes(HARNESS.as_bytes()))
                .map_err(|e| Error::Witness(format!("circom-1 harness load failed: {e}")))?;

            // Hand the (large) JSON blobs to JS as globals, then parse + run inside the engine.
            // Passing them as strings avoids embedding a ~19MB object literal in parsed source.
            ctx.global_object()
                .set(js_string!("__circuitJSON__"), JsValue::from(JsString::from(circuit_json.as_str())), false, &mut ctx)
                .map_err(|e| Error::Witness(format!("circom-1: set circuit failed: {e}")))?;
            ctx.global_object()
                .set(js_string!("__inputsJSON__"), JsValue::from(JsString::from(inputs_json.as_str())), false, &mut ctx)
                .map_err(|e| Error::Witness(format!("circom-1: set inputs failed: {e}")))?;

            let driver = r#"
                JSON.stringify(
                    calculateWitnessJSON(JSON.parse(__circuitJSON__), JSON.parse(__inputsJSON__))
                )
            "#;
            let result = ctx
                .eval(Source::from_bytes(driver.as_bytes()))
                .map_err(|e| Error::Witness(format!("circom-1 witness calculation failed: {e}")))?;
            let json = result
                .to_string(&mut ctx)
                .map_err(|e| Error::Witness(format!("circom-1: bad result: {e}")))?
                .to_std_string_escaped();
            serde_json::from_str(&json)
                .map_err(|e| Error::Witness(format!("circom-1: witness JSON parse failed: {e}")))
        })
        .map_err(|e| Error::Witness(format!("circom-1: spawn failed: {e}")))?;

    let decs = handle
        .join()
        .map_err(|_| Error::Witness("circom-1: witness thread panicked".into()))??;
    decs.iter().map(|s| fr_from_dec_str(s)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Validates the circom-1 witness calculator against a snarkjs-0.1.x-produced witness for the
    // Tornado `withdraw` circuit. Gated on env vars (the ~19MB circuit isn't a committed fixture):
    //   CIRCOM1_CIRCUIT=withdraw.json CIRCOM1_INPUTS=inputs.json \
    //   CIRCOM1_EXPECTED=withdraw_witness.json cargo test --features native circom1 -- --nocapture
    #[test]
    fn circom1_witness_matches_snarkjs() {
        let (circuit, inputs, expected) = match (
            std::env::var("CIRCOM1_CIRCUIT"),
            std::env::var("CIRCOM1_INPUTS"),
            std::env::var("CIRCOM1_EXPECTED"),
        ) {
            (Ok(c), Ok(i), Ok(e)) => (c, i, e),
            _ => {
                eprintln!("skipping: set CIRCOM1_CIRCUIT / CIRCOM1_INPUTS / CIRCOM1_EXPECTED");
                return;
            }
        };
        let circuit_json = std::fs::read_to_string(circuit).unwrap();
        let inputs_json = std::fs::read_to_string(inputs).unwrap();
        let expected_decs: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(expected).unwrap()).unwrap();

        let w = witness_from_circom1(&circuit_json, &inputs_json).unwrap();
        let expected: Vec<Fr> = expected_decs.iter().map(|s| fr_from_dec_str(s).unwrap()).collect();
        assert_eq!(w.len(), expected.len(), "witness length");
        for (i, (a, b)) in w.iter().zip(expected.iter()).enumerate() {
            assert_eq!(a, b, "witness[{i}] mismatch");
        }
        eprintln!("circom-1 witness matches snarkjs ({} signals)", w.len());
    }
}
