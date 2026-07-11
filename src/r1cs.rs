//! R1CS ingestion — pure Rust, no wasmer (§9.1).
//!
//! Parses circom's documented `.r1cs` binary format into arkworks-friendly constraint
//! matrices, and bridges them to `ark-groth16` via a [`ConstraintSynthesizer`]. This is
//! file-format *glue*, not cryptography (§1.1) — deliberately independent of `ark-circom`
//! so no WASM runtime is pulled in.
//!
//! Used by [`crate::setup`] (parameter generation) and [`crate::prove`] (constraint
//! synthesis around a precomputed witness).

use std::io::{Cursor, Read};

use ark_bn254::Fr;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, SynthesisError, Variable,
};
use num_bigint::BigUint;

use crate::error::{Error, Result};

const R1CS_MAGIC: &[u8; 4] = b"r1cs";
const SEC_HEADER: u32 = 1;
const SEC_CONSTRAINTS: u32 = 2;

/// One R1CS constraint as three sparse rows `(wire_index, coeff)`:
/// `⟨a, w⟩ · ⟨b, w⟩ = ⟨c, w⟩`.
#[derive(Clone, Default)]
pub struct Constraint {
    pub a: Vec<(usize, Fr)>,
    pub b: Vec<(usize, Fr)>,
    pub c: Vec<(usize, Fr)>,
}

/// Circom R1CS constraint system in arkworks index order (wire 0 == the constant `1`).
#[derive(Clone)]
pub struct R1cs {
    pub num_wires: usize,
    pub num_public: usize, // nPubOut + nPubIn — drives the emitted verifier's array sizes
    pub constraints: Vec<Constraint>,
}

impl R1cs {
    /// Number of private/auxiliary wires (everything past `1` + public inputs).
    pub fn num_aux(&self) -> usize {
        self.num_wires - 1 - self.num_public
    }
}

/// Read and parse a circom `.r1cs` file (§9.1).
pub fn read_r1cs(path: &str) -> Result<R1cs> {
    let bytes = std::fs::read(path).map_err(|e| Error::Setup(format!("cannot read {path}: {e}")))?;
    parse_r1cs(&bytes)
}

/// Parse the circom `.r1cs` binary format (magic `r1cs`, section-based).
pub fn parse_r1cs(bytes: &[u8]) -> Result<R1cs> {
    let mut cur = Cursor::new(bytes);

    let mut magic = [0u8; 4];
    read_exact(&mut cur, &mut magic)?;
    if &magic != R1CS_MAGIC {
        return Err(Error::Setup("not a circom .r1cs file (bad magic)".into()));
    }
    let _version = read_u32(&mut cur)?;
    let n_sections = read_u32(&mut cur)?;

    let mut field_bytes = 0usize;
    let mut num_wires = 0usize;
    let mut num_public = 0usize;
    let mut n_constraints = 0usize;
    let mut constraints_region: Option<(usize, usize)> = None; // (offset, len)

    for _ in 0..n_sections {
        let sec_type = read_u32(&mut cur)?;
        let sec_size = read_u64(&mut cur)? as usize;
        let start = cur.position() as usize;

        match sec_type {
            SEC_HEADER => {
                field_bytes = read_u32(&mut cur)? as usize;
                skip(&mut cur, field_bytes)?; // prime (unused; we assume BN254 Fr)
                num_wires = read_u32(&mut cur)? as usize;
                let n_pub_out = read_u32(&mut cur)? as usize;
                let n_pub_in = read_u32(&mut cur)? as usize;
                let _n_prv_in = read_u32(&mut cur)?;
                let _n_labels = read_u64(&mut cur)?;
                n_constraints = read_u32(&mut cur)? as usize;
                num_public = n_pub_out + n_pub_in;
            }
            SEC_CONSTRAINTS => {
                // Parse after the header is known; record the region for a second pass.
                constraints_region = Some((start, sec_size));
            }
            _ => {}
        }
        cur.set_position((start + sec_size) as u64);
    }

    if field_bytes == 0 {
        return Err(Error::Setup(".r1cs missing header section".into()));
    }
    let (coff, clen) = constraints_region
        .ok_or_else(|| Error::Setup(".r1cs missing constraints section".into()))?;

    let mut ccur = Cursor::new(&bytes[coff..coff + clen]);
    let mut constraints = Vec::with_capacity(n_constraints);
    for _ in 0..n_constraints {
        constraints.push(Constraint {
            a: read_lc(&mut ccur, field_bytes)?,
            b: read_lc(&mut ccur, field_bytes)?,
            c: read_lc(&mut ccur, field_bytes)?,
        });
    }

    Ok(R1cs {
        num_wires,
        num_public,
        constraints,
    })
}

fn read_lc<T: AsRef<[u8]>>(cur: &mut Cursor<T>, field_bytes: usize) -> Result<Vec<(usize, Fr)>> {
    let n = read_u32(cur)? as usize;
    let mut lc = Vec::with_capacity(n);
    let mut buf = vec![0u8; field_bytes];
    for _ in 0..n {
        let wire = read_u32(cur)? as usize;
        read_exact(cur, &mut buf)?;
        lc.push((wire, fr_from_le(&buf)));
    }
    Ok(lc)
}

fn fr_from_le(bytes: &[u8]) -> Fr {
    Fr::from(BigUint::from_bytes_le(bytes))
}

// --- little-endian primitive readers over a Cursor ---

fn read_exact<T: AsRef<[u8]>>(cur: &mut Cursor<T>, buf: &mut [u8]) -> Result<()> {
    cur.read_exact(buf)
        .map_err(|e| Error::Setup(format!("truncated .r1cs: {e}")))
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

fn skip<T: AsRef<[u8]>>(cur: &mut Cursor<T>, n: usize) -> Result<()> {
    cur.set_position(cur.position() + n as u64);
    Ok(())
}

/// An R1CS circuit for `ark-groth16`: the constraint structure, plus an optional full
/// witness assignment (index 0 == `1`) that is present when proving and absent at setup.
pub struct R1csCircuit {
    pub r1cs: R1cs,
    pub witness: Option<Vec<Fr>>,
}

impl ConstraintSynthesizer<Fr> for R1csCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> std::result::Result<(), SynthesisError> {
        let R1cs {
            num_wires,
            num_public,
            constraints,
        } = self.r1cs;
        let witness = self.witness;

        // Map circom wire index -> ark Variable. Wire 0 is the constant `1`.
        let mut vars = Vec::with_capacity(num_wires);
        vars.push(Variable::One);
        let value_at = |i: usize| -> std::result::Result<Fr, SynthesisError> {
            witness
                .as_ref()
                .map(|w| w[i])
                .ok_or(SynthesisError::AssignmentMissing)
        };
        for i in 1..num_wires {
            let var = if i <= num_public {
                cs.new_input_variable(|| value_at(i))?
            } else {
                cs.new_witness_variable(|| value_at(i))?
            };
            vars.push(var);
        }

        let to_lc = |terms: &[(usize, Fr)]| -> LinearCombination<Fr> {
            let mut lc = LinearCombination::zero();
            for &(wire, coeff) in terms {
                lc += (coeff, vars[wire]);
            }
            lc
        };
        for con in &constraints {
            cs.enforce_constraint(to_lc(&con.a), to_lc(&con.b), to_lc(&con.c))?;
        }
        Ok(())
    }
}
