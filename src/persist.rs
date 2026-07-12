//! `ProvingKey` persistence (§8 B1, `native` feature).
//!
//! Serializes a full proving key — the arkworks `ProvingKey` (CRS), the optional `.wasm`
//! witness calculator, and the `ProvingSource` (R1CS or constraint matrices) — so a key
//! produced by `setup_circom` / `import_*` can be reloaded in a later process and used to
//! prove without recompiling or re-importing.

use std::io::{Cursor, Read, Write};

use ark_bn254::{Bn254, Fr};
use ark_groth16::ProvingKey as ArkProvingKey;
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

use crate::error::{Error, Result};
use crate::r1cs::{Constraint, R1cs};
use crate::setup::{ProvingKey, ProvingSource};

const MAGIC: &[u8; 6] = b"g16pk1";

fn io<E: std::fmt::Display>(e: E) -> Error {
    Error::Setup(format!("proving key persist: {e}"))
}

fn wu64<W: Write>(w: &mut W, x: usize) -> Result<()> {
    w.write_all(&(x as u64).to_le_bytes()).map_err(io)
}
fn ru64<R: Read>(r: &mut R) -> Result<usize> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(io)?;
    Ok(u64::from_le_bytes(b) as usize)
}
fn wfr<W: Write>(w: &mut W, x: &Fr) -> Result<()> {
    x.serialize_uncompressed(w).map_err(io)
}
fn rfr<R: Read>(r: &mut R) -> Result<Fr> {
    Fr::deserialize_uncompressed(r).map_err(io)
}

/// linear combination as `(Fr, signal)` — the `ConstraintMatrices` layout.
fn w_lc_fi<W: Write>(w: &mut W, lc: &[(Fr, usize)]) -> Result<()> {
    wu64(w, lc.len())?;
    for (c, i) in lc {
        wfr(w, c)?;
        wu64(w, *i)?;
    }
    Ok(())
}
fn r_lc_fi<R: Read>(r: &mut R) -> Result<Vec<(Fr, usize)>> {
    let n = ru64(r)?;
    (0..n).map(|_| Ok((rfr(r)?, ru64(r)?))).collect()
}

/// linear combination as `(signal, Fr)` — the `R1cs` layout.
fn w_lc_if<W: Write>(w: &mut W, lc: &[(usize, Fr)]) -> Result<()> {
    wu64(w, lc.len())?;
    for (i, c) in lc {
        wu64(w, *i)?;
        wfr(w, c)?;
    }
    Ok(())
}
fn r_lc_if<R: Read>(r: &mut R) -> Result<Vec<(usize, Fr)>> {
    let n = ru64(r)?;
    (0..n).map(|_| Ok((ru64(r)?, rfr(r)?))).collect()
}

fn w_matrix<W: Write>(w: &mut W, rows: &[Vec<(Fr, usize)>]) -> Result<()> {
    wu64(w, rows.len())?;
    for row in rows {
        w_lc_fi(w, row)?;
    }
    Ok(())
}
fn r_matrix<R: Read>(r: &mut R) -> Result<Vec<Vec<(Fr, usize)>>> {
    let n = ru64(r)?;
    (0..n).map(|_| r_lc_fi(r)).collect()
}

fn w_matrices<W: Write>(w: &mut W, m: &ConstraintMatrices<Fr>) -> Result<()> {
    wu64(w, m.num_instance_variables)?;
    wu64(w, m.num_witness_variables)?;
    wu64(w, m.num_constraints)?;
    w_matrix(w, &m.a)?;
    w_matrix(w, &m.b)?;
    w_matrix(w, &m.c)
}
fn r_matrices<R: Read>(r: &mut R) -> Result<ConstraintMatrices<Fr>> {
    let num_instance_variables = ru64(r)?;
    let num_witness_variables = ru64(r)?;
    let num_constraints = ru64(r)?;
    let a = r_matrix(r)?;
    let b = r_matrix(r)?;
    let c = r_matrix(r)?;
    Ok(ConstraintMatrices {
        num_instance_variables,
        num_witness_variables,
        num_constraints,
        a_num_non_zero: a.iter().map(|r| r.len()).sum(),
        b_num_non_zero: b.iter().map(|r| r.len()).sum(),
        c_num_non_zero: c.iter().map(|r| r.len()).sum(),
        a,
        b,
        c,
    })
}

fn w_r1cs<W: Write>(w: &mut W, r1cs: &R1cs) -> Result<()> {
    wu64(w, r1cs.num_wires)?;
    wu64(w, r1cs.num_public)?;
    wu64(w, r1cs.constraints.len())?;
    for con in &r1cs.constraints {
        w_lc_if(w, &con.a)?;
        w_lc_if(w, &con.b)?;
        w_lc_if(w, &con.c)?;
    }
    Ok(())
}
fn r_r1cs<R: Read>(r: &mut R) -> Result<R1cs> {
    let num_wires = ru64(r)?;
    let num_public = ru64(r)?;
    let n = ru64(r)?;
    let constraints = (0..n)
        .map(|_| {
            Ok(Constraint {
                a: r_lc_if(r)?,
                b: r_lc_if(r)?,
                c: r_lc_if(r)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(R1cs {
        num_wires,
        num_public,
        constraints,
    })
}

/// Serialize a proving key to `path`.
pub fn save_pk(pk: &ProvingKey, path: &str) -> Result<()> {
    let mut buf = Vec::new();
    buf.write_all(MAGIC).map_err(io)?;
    pk.pk.serialize_uncompressed(&mut buf).map_err(io)?;
    match &pk.wasm {
        Some(w) => {
            buf.push(1);
            wu64(&mut buf, w.len())?;
            buf.extend_from_slice(w);
        }
        None => buf.push(0),
    }
    match &pk.source {
        ProvingSource::Native(r1cs) => {
            buf.push(0);
            w_r1cs(&mut buf, r1cs)?;
        }
        ProvingSource::Ceremony(m) => {
            buf.push(1);
            w_matrices(&mut buf, m)?;
        }
        ProvingSource::Legacy(m) => {
            buf.push(2);
            w_matrices(&mut buf, m)?;
        }
    }
    std::fs::write(path, buf).map_err(|e| io(format!("write {path}: {e}")))?;
    Ok(())
}

/// Load a proving key previously written by [`save_pk`].
pub fn load_pk(path: &str) -> Result<ProvingKey> {
    let data = std::fs::read(path).map_err(|e| io(format!("read {path}: {e}")))?;
    let mut cur = Cursor::new(&data[..]);

    let mut magic = [0u8; 6];
    cur.read_exact(&mut magic).map_err(io)?;
    if &magic != MAGIC {
        return Err(Error::Setup("not a groth16py proving key file".into()));
    }
    let pk = ArkProvingKey::<Bn254>::deserialize_uncompressed(&mut cur).map_err(io)?;

    let mut tag = [0u8; 1];
    cur.read_exact(&mut tag).map_err(io)?;
    let wasm = if tag[0] == 1 {
        let n = ru64(&mut cur)?;
        let mut w = vec![0u8; n];
        cur.read_exact(&mut w).map_err(io)?;
        Some(w)
    } else {
        None
    };

    cur.read_exact(&mut tag).map_err(io)?;
    let source = match tag[0] {
        0 => ProvingSource::Native(r_r1cs(&mut cur)?),
        1 => ProvingSource::Ceremony(Box::new(r_matrices(&mut cur)?)),
        2 => ProvingSource::Legacy(Box::new(r_matrices(&mut cur)?)),
        other => return Err(Error::Setup(format!("unknown proving-key source tag {other}"))),
    };

    Ok(ProvingKey { pk, wasm, source })
}
