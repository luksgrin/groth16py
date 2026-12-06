//! Legacy **circom-1** compilation in pure Rust (§9.2, R-C1, `native` feature).
//!
//! The Tornado-era circuits are circom-1 (`signal private input`, no `pragma`); groth16py's
//! circom compiler crates are circom-2, which produces a *different wire order* — so a circom-2
//! recompile is incompatible with the deployed keys/verifier. Instead we run the actual
//! `circom@0.0.35` compiler (vendored under `vendor/circom1/`) inside [`boa_engine`], a pure-Rust
//! JS engine — no Node. Because it *is* `circom@0.0.35`, the output (`withdraw.json`) is
//! wire-identical to the original, so a clean-checkout recompile stays compatible with the
//! committed legacy keys and the deployed verifier (R-C1).

use boa_engine::{js_string, Context, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source};
use pyo3::prelude::*;

use crate::error::{Error, Result};

/// The CommonJS loader + `fs`/`path`/`assert` shims that host the vendored compiler.
const HARNESS: &str = include_str!("circom1_compile_harness.js");

// The vendored `circom@0.0.35` sources (GPL-3.0) + big-integer, served to the JS `require` shim.
const COMPILER_JS: &str = include_str!("vendor/circom1/compiler.js");
const EXEC_JS: &str = include_str!("vendor/circom1/exec.js");
const GENCODE_JS: &str = include_str!("vendor/circom1/gencode.js");
const GENOPTCODE_JS: &str = include_str!("vendor/circom1/genOptCode.js");
const LCALGEBRA_JS: &str = include_str!("vendor/circom1/lcalgebra.js");
const JAZ_JS: &str = include_str!("vendor/circom1/jaz.js");
const BIGINT_JS: &str = include_str!("vendor/circom1/big-integer.js");

/// The AST walk + include recursion is deep; match `crate::circom1`'s generous limits.
const NATIVE_STACK_BYTES: usize = 1 << 30;
const JS_LIMIT: usize = 1 << 16;

/// `__readFile(path)` host: read a source/include file from disk (the compiler's only I/O).
fn read_file_native(_this: &JsValue, args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let path = args
        .first()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsNativeError::typ().with_message("__readFile: path required"))?
        .to_std_string_escaped();
    match std::fs::read_to_string(&path) {
        Ok(s) => Ok(JsValue::from(JsString::from(s.as_str()))),
        Err(e) => Err(JsNativeError::error().with_message(format!("cannot read {path}: {e}")).into()),
    }
}

/// `__fileExists(path)` host: does a file exist? Used by the include search-path resolver.
fn file_exists_native(_this: &JsValue, args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let path = args
        .first()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsNativeError::typ().with_message("__fileExists: path required"))?
        .to_std_string_escaped();
    Ok(JsValue::from(std::path::Path::new(&path).is_file()))
}

/// `__moduleSource(key)` host: return an embedded circom-1 module source for the `require` shim.
fn module_source_native(_this: &JsValue, args: &[JsValue], _ctx: &mut Context) -> JsResult<JsValue> {
    let key = args
        .first()
        .and_then(|v| v.as_string())
        .ok_or_else(|| JsNativeError::typ().with_message("__moduleSource: key required"))?
        .to_std_string_escaped();
    let src = match key.as_str() {
        "compiler" => COMPILER_JS,
        "exec" => EXEC_JS,
        "gencode" => GENCODE_JS,
        "genOptCode" | "genoptcode" => GENOPTCODE_JS,
        "lcalgebra" => LCALGEBRA_JS,
        "jaz" => JAZ_JS,
        "big-integer" => BIGINT_JS,
        other => {
            return Err(JsNativeError::error()
                .with_message(format!("circom1: unknown module {other}"))
                .into())
        }
    };
    Ok(JsValue::from(JsString::from(src)))
}

/// Compile a circom-1 source with the vendored `circom@0.0.35` (pure Rust, no Node), returning
/// the compiled-circuit JSON (the `withdraw.json` shape). Includes are resolved relative to the
/// source file, exactly as circom-1 does — so the include paths in the `.circom` (e.g.
/// `../node_modules/circomlib/...`) must exist on disk.
pub fn compile_circom1(circom_path: &str, link_libraries: &[String]) -> Result<String> {
    // circom resolves includes relative to the source's absolute directory.
    let abs = std::fs::canonicalize(circom_path)
        .map_err(|e| Error::Witness(format!("circom1: cannot find {circom_path}: {e}")))?
        .to_string_lossy()
        .into_owned();
    let link_json = serde_json::to_string(link_libraries).unwrap_or_else(|_| "[]".into());

    let handle = std::thread::Builder::new()
        .stack_size(NATIVE_STACK_BYTES)
        .spawn(move || -> Result<String> {
            let mut ctx = Context::default();
            ctx.runtime_limits_mut().set_stack_size_limit(JS_LIMIT);
            ctx.runtime_limits_mut().set_recursion_limit(JS_LIMIT);

            ctx.register_global_callable(
                js_string!("__readFile"),
                1,
                NativeFunction::from_fn_ptr(read_file_native),
            )
            .map_err(|e| Error::Witness(format!("circom1: register __readFile: {e}")))?;
            ctx.register_global_callable(
                js_string!("__moduleSource"),
                1,
                NativeFunction::from_fn_ptr(module_source_native),
            )
            .map_err(|e| Error::Witness(format!("circom1: register __moduleSource: {e}")))?;
            ctx.register_global_callable(
                js_string!("__fileExists"),
                1,
                NativeFunction::from_fn_ptr(file_exists_native),
            )
            .map_err(|e| Error::Witness(format!("circom1: register __fileExists: {e}")))?;

            ctx.eval(Source::from_bytes(HARNESS.as_bytes()))
                .map_err(|e| Error::Witness(format!("circom1 harness load failed: {e}")))?;

            ctx.global_object()
                .set(js_string!("__SRC__"), JsValue::from(JsString::from(abs.as_str())), false, &mut ctx)
                .map_err(|e| Error::Witness(format!("circom1: set src: {e}")))?;
            ctx.global_object()
                .set(js_string!("__LINK_DIRS_JSON__"), JsValue::from(JsString::from(link_json.as_str())), false, &mut ctx)
                .map_err(|e| Error::Witness(format!("circom1: set link dirs: {e}")))?;

            ctx.eval(Source::from_bytes(b"__compileCircom1(__SRC__)"))
                .map_err(|e| Error::Witness(format!("circom1 compile launch failed: {e}")))?;
            // circom's `compile` is async; drive the promise's microtasks to completion.
            let _ = ctx.run_jobs();

            let err = ctx
                .global_object()
                .get(js_string!("__error"), &mut ctx)
                .map_err(|e| Error::Witness(format!("circom1: read error: {e}")))?;
            if !err.is_null_or_undefined() {
                let msg = err.to_string(&mut ctx).map(|s| s.to_std_string_escaped()).unwrap_or_default();
                return Err(Error::Witness(format!("circom1 compile failed: {msg}")));
            }
            let result = ctx
                .global_object()
                .get(js_string!("__result"), &mut ctx)
                .map_err(|e| Error::Witness(format!("circom1: read result: {e}")))?;
            if result.is_null_or_undefined() {
                return Err(Error::Witness("circom1 compile produced no output".into()));
            }
            Ok(result
                .to_string(&mut ctx)
                .map_err(|e| Error::Witness(format!("circom1: bad result: {e}")))?
                .to_std_string_escaped())
        })
        .map_err(|e| Error::Witness(format!("circom1: spawn failed: {e}")))?;

    handle
        .join()
        .map_err(|_| Error::Witness("circom1 compile thread panicked".into()))?
}

/// Compile a legacy **circom-1** circuit in-process (pure Rust via boa — no Node), reproducing
/// `circom@0.0.35`'s output. Returns the compiled-circuit JSON (`withdraw.json` shape); if `out`
/// is given, also writes it there. Because the output is wire-identical to the original circom-1
/// compiler, the result stays compatible with the deployed legacy keys/verifier (R-C1). Includes
/// (e.g. circomlib) are resolved relative to the source file, as circom-1 does.
///
/// BN254 only: circom-1 has no `--prime` option, so `curve` must be `"bn254"`.
#[pyfunction]
#[pyo3(signature = (circom_path, link_libraries = Vec::new(), out = None, curve = "bn254"))]
pub fn compile_legacy(
    py: Python<'_>,
    circom_path: &str,
    link_libraries: Vec<String>,
    out: Option<&str>,
    curve: &str,
) -> PyResult<String> {
    crate::curve::require_bn254(crate::curve::Curve::parse(curve)?, "compile_legacy (circom-1)")?;
    let json = py.allow_threads(|| compile_circom1(circom_path, &link_libraries))?;
    if let Some(path) = out {
        std::fs::write(path, &json)
            .map_err(|e| Error::Witness(format!("circom1: cannot write {path}: {e}")))?;
    }
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Validates that the vendored circom@0.0.35 reproduces the original's wire order. Gated on
    // env vars (the circuit + circomlib aren't committed fixtures):
    //   CIRCOM1_SRC=withdraw.circom CIRCOM1_REF=withdraw.json \
    //   cargo test --features native --release compile -- --nocapture
    #[test]
    fn compile_circom1_matches_reference_wire_order() {
        let (src, reference) = match (std::env::var("CIRCOM1_SRC"), std::env::var("CIRCOM1_REF")) {
            (Ok(s), Ok(r)) => (s, r),
            _ => {
                eprintln!("skipping: set CIRCOM1_SRC and CIRCOM1_REF");
                return;
            }
        };
        let links: Vec<String> = std::env::var("CIRCOM1_LINK").ok().into_iter().collect();
        let out = compile_circom1(&src, &links).unwrap();
        let mine: serde_json::Value = serde_json::from_str(&out).unwrap();
        let refj: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(reference).unwrap()).unwrap();
        // Wire order = constraints + signal→index map; both must be byte-identical to the original.
        assert_eq!(mine["constraints"], refj["constraints"], "constraints differ");
        assert_eq!(mine["signalName2Idx"], refj["signalName2Idx"], "signal wire order differs");
        assert_eq!(mine["nVars"], refj["nVars"], "nVars differs");
        eprintln!("circom-1 recompile is wire-identical ({} constraints)", mine["constraints"].as_array().unwrap().len());
    }
}
