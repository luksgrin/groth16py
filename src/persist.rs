//! `ProvingKey` persistence (§8 B1, `native` feature).
//!
//! Serializes a full proving key — the arkworks `ProvingKey` (CRS), the optional `.wasm`
//! witness calculator, and the `ProvingSource` (R1CS or constraint matrices) — so a key
//! produced by `setup_circom` / `import_*` can be reloaded in a later process and used to
//! prove without recompiling or re-importing.
//!
//! Format: `b"g16pk2" || curve tag (1 byte) || body`. 0.2.x files (`b"g16pk1" || body`) carry
//! no tag and are BN254. The body is the same for every curve, generic over its scalar field.
//!
//! Proving-source tags: `0` native setup in the libsnark QAP basis (groth16py < 0.4), `1` imported
//! `.zkey` (matrices), `2` legacy websnark/snarkjs-0.1.x key, `3` native setup in the circom QAP
//! basis (groth16py >= 0.4), `4` imported `.zkey` with its contributions section kept for a
//! byte-faithful `.zkey` re-export. Tags 3 and 4 are new in 0.4; older versions reject them.

use std::io::{Cursor, Read, Write};

use ark_ec::pairing::Pairing;
use ark_ff::PrimeField;
use ark_groth16::ProvingKey as ArkProvingKey;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

use crate::curve::{Curve, CurveSpec};
use crate::error::{Error, Result};
use crate::r1cs::{Constraint, ConstraintMatrices, R1cs};
use crate::setup::{AnyPk, PkData, ProvingKey, ProvingSource};
use crate::{dispatch, with_curve};

/// 0.2.x format: untagged, BN254.
const MAGIC_V1: &[u8; 6] = b"g16pk1";
/// 0.3 format: followed by a one-byte curve tag ([`Curve::tag`]).
const MAGIC_V2: &[u8; 6] = b"g16pk2";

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
fn wfr<F: PrimeField, W: Write>(w: &mut W, x: &F) -> Result<()> {
    x.serialize_uncompressed(w).map_err(io)
}
fn rfr<F: PrimeField, R: Read>(r: &mut R) -> Result<F> {
    F::deserialize_uncompressed(r).map_err(io)
}

/// linear combination as `(Fr, signal)` — the `ConstraintMatrices` layout.
fn w_lc_fi<F: PrimeField, W: Write>(w: &mut W, lc: &[(F, usize)]) -> Result<()> {
    wu64(w, lc.len())?;
    for (c, i) in lc {
        wfr(w, c)?;
        wu64(w, *i)?;
    }
    Ok(())
}
fn r_lc_fi<F: PrimeField, R: Read>(r: &mut R) -> Result<Vec<(F, usize)>> {
    let n = ru64(r)?;
    (0..n).map(|_| Ok((rfr(r)?, ru64(r)?))).collect()
}

/// linear combination as `(signal, Fr)` — the `R1cs` layout.
fn w_lc_if<F: PrimeField, W: Write>(w: &mut W, lc: &[(usize, F)]) -> Result<()> {
    wu64(w, lc.len())?;
    for (i, c) in lc {
        wu64(w, *i)?;
        wfr(w, c)?;
    }
    Ok(())
}
fn r_lc_if<F: PrimeField, R: Read>(r: &mut R) -> Result<Vec<(usize, F)>> {
    let n = ru64(r)?;
    (0..n).map(|_| Ok((ru64(r)?, rfr(r)?))).collect()
}

fn w_matrix<F: PrimeField, W: Write>(w: &mut W, rows: &[Vec<(F, usize)>]) -> Result<()> {
    wu64(w, rows.len())?;
    for row in rows {
        w_lc_fi(w, row)?;
    }
    Ok(())
}
fn r_matrix<F: PrimeField, R: Read>(r: &mut R) -> Result<Vec<Vec<(F, usize)>>> {
    let n = ru64(r)?;
    (0..n).map(|_| r_lc_fi(r)).collect()
}

fn w_matrices<F: PrimeField, W: Write>(w: &mut W, m: &ConstraintMatrices<F>) -> Result<()> {
    wu64(w, m.num_instance_variables)?;
    wu64(w, m.num_witness_variables)?;
    wu64(w, m.num_constraints)?;
    w_matrix(w, &m.a)?;
    w_matrix(w, &m.b)?;
    w_matrix(w, &m.c)
}
fn r_matrices<F: PrimeField, R: Read>(r: &mut R) -> Result<ConstraintMatrices<F>> {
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

fn w_r1cs<F: PrimeField, W: Write>(w: &mut W, r1cs: &R1cs<F>) -> Result<()> {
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
fn r_r1cs<F: PrimeField, R: Read>(r: &mut R) -> Result<R1cs<F>> {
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
    buf.write_all(MAGIC_V2).map_err(io)?;
    buf.push(pk.curve().tag());
    dispatch!(&pk.inner, AnyPk, data, _E => write_body(&mut buf, data))?;
    std::fs::write(path, buf).map_err(|e| io(format!("write {path}: {e}")))?;
    Ok(())
}

fn write_body<E: Pairing>(buf: &mut Vec<u8>, pk: &PkData<E>) -> Result<()> {
    pk.pk.serialize_uncompressed(&mut *buf).map_err(io)?;
    match &pk.wasm {
        Some(w) => {
            buf.push(1);
            wu64(buf, w.len())?;
            buf.extend_from_slice(w);
        }
        None => buf.push(0),
    }
    match &pk.source {
        ProvingSource::Native(r1cs) => {
            buf.push(0);
            w_r1cs(buf, r1cs)?;
        }
        ProvingSource::NativeCircom(r1cs) => {
            buf.push(3);
            w_r1cs(buf, r1cs)?;
        }
        ProvingSource::Ceremony { matrices, mpc: None } => {
            buf.push(1);
            w_matrices(buf, matrices)?;
        }
        ProvingSource::Ceremony { matrices, mpc: Some(mpc) } => {
            buf.push(4);
            w_matrices(buf, matrices)?;
            wu64(buf, mpc.len())?;
            buf.extend_from_slice(mpc);
        }
        ProvingSource::Legacy(m) => {
            buf.push(2);
            w_matrices(buf, m)?;
        }
    }
    Ok(())
}

/// Load a proving key previously written by [`save_pk`] (or by groth16py 0.2.x, as BN254).
pub fn load_pk(path: &str) -> Result<ProvingKey> {
    let data = std::fs::read(path).map_err(|e| io(format!("read {path}: {e}")))?;
    let mut cur = Cursor::new(&data[..]);

    let mut magic = [0u8; 6];
    cur.read_exact(&mut magic).map_err(io)?;
    let curve = if &magic == MAGIC_V1 {
        Curve::Bn254
    } else if &magic == MAGIC_V2 {
        let mut tag = [0u8; 1];
        cur.read_exact(&mut tag).map_err(io)?;
        Curve::from_tag(tag[0])?
    } else {
        return Err(Error::Setup("not a groth16py proving key file".into()));
    };
    with_curve!(curve, E => read_body::<E>(&mut cur))
}

fn read_body<E: CurveSpec>(cur: &mut Cursor<&[u8]>) -> Result<ProvingKey> {
    let pk = ArkProvingKey::<E>::deserialize_uncompressed(&mut *cur).map_err(io)?;

    let mut tag = [0u8; 1];
    cur.read_exact(&mut tag).map_err(io)?;
    let wasm = if tag[0] == 1 {
        let n = ru64(cur)?;
        let mut w = vec![0u8; n];
        cur.read_exact(&mut w).map_err(io)?;
        Some(w)
    } else {
        None
    };

    cur.read_exact(&mut tag).map_err(io)?;
    let source = match tag[0] {
        0 => ProvingSource::Native(r_r1cs(cur)?),
        1 => ProvingSource::Ceremony {
            matrices: Box::new(r_matrices(cur)?),
            mpc: None,
        },
        2 => ProvingSource::Legacy(Box::new(r_matrices(cur)?)),
        3 => ProvingSource::NativeCircom(r_r1cs(cur)?),
        4 => {
            let matrices = Box::new(r_matrices(cur)?);
            let n = ru64(cur)?;
            let mut mpc = vec![0u8; n];
            cur.read_exact(&mut mpc).map_err(io)?;
            ProvingSource::Ceremony {
                matrices,
                mpc: Some(mpc),
            }
        }
        other => return Err(Error::Setup(format!("unknown proving-key source tag {other}"))),
    };

    Ok(ProvingKey::new::<E>(pk, wasm, source))
}
