//! Witness handling — PURE RUST, NO WASMER (§9.1).
//!
//! Two ways to obtain a witness, both wasmer-free:
//!   - [`read_wtns`] (default): parse a precomputed `.wtns` file (snarkjs/circom format).
//!     The witness may be produced by any tool; the library just reads it.
//!   - [`witness_from_graph`] (`native` feature): evaluate a `circom-witnesscalc` circuit
//!     **graph** in pure Rust — no WASM runtime, unlike `ark-circom`. This is the crate-based
//!     WASM-free path (§9.1 option 2).
//!
//! Both yield a full assignment `Vec<Fr>` (index 0 == the constant `1`).

use std::io::{Cursor, Read};

use ark_bn254::Fr;
use num_bigint::BigUint;

use crate::error::{Error, Result};

const WTNS_MAGIC: &[u8; 4] = b"wtns";
const WTNS_SEC_HEADER: u32 = 1;
const WTNS_SEC_DATA: u32 = 2;

/// Read a `.wtns` witness file into a full assignment (§9).
pub fn read_wtns(path: &str) -> Result<Vec<Fr>> {
    let bytes =
        std::fs::read(path).map_err(|e| Error::Witness(format!("cannot read {path}: {e}")))?;
    parse_wtns(&bytes)
}

/// Parse the snarkjs/circom `.wtns` binary format into field elements.
pub fn parse_wtns(bytes: &[u8]) -> Result<Vec<Fr>> {
    let mut cur = Cursor::new(bytes);

    let mut magic = [0u8; 4];
    read_exact(&mut cur, &mut magic)?;
    if &magic != WTNS_MAGIC {
        return Err(Error::Witness("not a .wtns file (bad magic)".into()));
    }
    let _version = read_u32(&mut cur)?;
    let n_sections = read_u32(&mut cur)?;

    let mut field_bytes = 0usize;
    let mut n_witness = 0usize;
    let mut data_region: Option<(usize, usize)> = None;

    for _ in 0..n_sections {
        let sec_type = read_u32(&mut cur)?;
        let sec_size = read_u64(&mut cur)? as usize;
        let start = cur.position() as usize;
        match sec_type {
            WTNS_SEC_HEADER => {
                field_bytes = read_u32(&mut cur)? as usize;
                cur.set_position(cur.position() + field_bytes as u64); // prime (unused)
                n_witness = read_u32(&mut cur)? as usize;
            }
            WTNS_SEC_DATA => data_region = Some((start, sec_size)),
            _ => {}
        }
        cur.set_position((start + sec_size) as u64);
    }

    if field_bytes == 0 {
        return Err(Error::Witness(".wtns missing header section".into()));
    }
    let (off, _len) = data_region.ok_or_else(|| Error::Witness(".wtns missing data section".into()))?;

    let mut dcur = Cursor::new(&bytes[off..]);
    let mut out = Vec::with_capacity(n_witness);
    let mut buf = vec![0u8; field_bytes];
    for _ in 0..n_witness {
        read_exact(&mut dcur, &mut buf)?;
        out.push(Fr::from(BigUint::from_bytes_le(&buf)));
    }
    Ok(out)
}

fn read_exact<T: AsRef<[u8]>>(cur: &mut Cursor<T>, buf: &mut [u8]) -> Result<()> {
    cur.read_exact(buf)
        .map_err(|e| Error::Witness(format!("truncated .wtns: {e}")))
}

fn read_u32<T: AsRef<[u8]>>(cur: &mut Cursor<T>) -> Result<u32> {
    let mut b = [0u8; 4];
    read_exact(cur, &mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64<T: AsRef<[u8]>>(cur: &mut Cursor<T>) -> Result<u64> {
    let mut b = [0u8; 8];
    read_exact(cur, &mut b)?;
    Ok(u64::from_le_bytes(b))
}

// --- native in-process witness generation (circom-witnesscalc graph, §9.1 option 2) ---

/// Evaluate a `circom-witnesscalc` graph over a circom input map, in pure Rust (§9.1).
/// `calc_witness` returns `.wtns` bytes, which we parse with [`parse_wtns`].
#[cfg(feature = "native")]
pub fn witness_from_graph(graph_path: &str, inputs_json: &str) -> Result<Vec<Fr>> {
    let graph = std::fs::read(graph_path)
        .map_err(|e| Error::Witness(format!("cannot read graph {graph_path}: {e}")))?;
    let wtns = circom_witnesscalc::calc_witness(inputs_json, &graph)
        .map_err(|e| Error::Witness(format!("witness calculation failed: {e}")))?;
    parse_wtns(&wtns)
}

/// Convert a Python input dict `{signal: int | [int, ...] | [[...]] }` into the JSON string
/// circom-witnesscalc expects (decimal strings). Requires the `native` feature.
#[cfg(feature = "native")]
pub fn pydict_to_inputs_json(inputs: &pyo3::Bound<'_, pyo3::types::PyDict>) -> Result<String> {
    use pyo3::types::{PyAnyMethods, PyDictMethods};

    fn to_json(v: &pyo3::Bound<'_, pyo3::PyAny>) -> Result<serde_json::Value> {
        use pyo3::types::{PyAnyMethods, PyListMethods};
        if let Ok(list) = v.downcast::<pyo3::types::PyList>() {
            let mut arr = Vec::with_capacity(list.len());
            for item in list.iter() {
                arr.push(to_json(&item)?);
            }
            Ok(serde_json::Value::Array(arr))
        } else if let Ok(n) = v.extract::<num_bigint::BigUint>() {
            Ok(serde_json::Value::String(n.to_string()))
        } else if let Ok(s) = v.extract::<String>() {
            Ok(serde_json::Value::String(s))
        } else {
            Err(Error::Witness(format!("unsupported input value: {v:?}")))
        }
    }

    let mut map = serde_json::Map::new();
    for (k, val) in inputs.iter() {
        let key: String = k
            .extract()
            .map_err(|_| Error::Witness("input keys must be strings".into()))?;
        map.insert(key, to_json(&val)?);
    }
    Ok(serde_json::Value::Object(map).to_string())
}
