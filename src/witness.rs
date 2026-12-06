//! Witness `.wtns` reader and writer — PURE RUST (§9.1).
//!
//! Parses a precomputed `.wtns` file (snarkjs/circom format) into a full assignment
//! `Vec<Fr>` (index 0 == the constant `1`). The witness may be produced by any tool; this
//! is the escape hatch used by `prove_wtns` in the default build. In-process witness
//! generation from a circom `.wasm` lives in [`crate::wasm_witness`] (`native` feature).

use std::io::{Cursor, Read};

use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;

use crate::error::{Error, Result};

const WTNS_MAGIC: &[u8; 4] = b"wtns";
const WTNS_SEC_HEADER: u32 = 1;
const WTNS_SEC_DATA: u32 = 2;

/// Read a BN254 `.wtns` witness file into a full assignment (§9). See [`read_wtns_as`].
pub fn read_wtns(path: &str) -> Result<Vec<Fr>> {
    read_wtns_as(path)
}

/// Read a `.wtns` witness file over the scalar field `F`.
pub fn read_wtns_as<F: PrimeField>(path: &str) -> Result<Vec<F>> {
    let bytes =
        std::fs::read(path).map_err(|e| Error::Witness(format!("cannot read {path}: {e}")))?;
    parse_wtns_as(&bytes)
}

/// Parse a BN254 snarkjs/circom `.wtns`. See [`parse_wtns_as`].
pub fn parse_wtns(bytes: &[u8]) -> Result<Vec<Fr>> {
    parse_wtns_as(bytes)
}

/// Parse the snarkjs/circom `.wtns` binary format into elements of `F`, rejecting a witness
/// whose header prime is not `F`'s modulus (i.e. computed for another curve).
pub fn parse_wtns_as<F: PrimeField>(bytes: &[u8]) -> Result<Vec<F>> {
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
                let mut prime = vec![0u8; field_bytes];
                read_exact(&mut cur, &mut prime)?;
                let prime = BigUint::from_bytes_le(&prime);
                let want: BigUint = F::MODULUS.into();
                if prime != want {
                    return Err(Error::Curve(format!(
                        ".wtns was computed over {} but the proving key's field is {}",
                        crate::r1cs::describe_prime(&prime),
                        crate::r1cs::describe_prime(&want)
                    )));
                }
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
        out.push(F::from(BigUint::from_bytes_le(&buf)));
    }
    Ok(out)
}

/// Serialize a full assignment (index 0 == `1`) as a snarkjs/circom `.wtns` (version 2):
///
/// ```text
/// "wtns" u32 version=2 u32 nSections=2
/// section 1 (header): u32 n8, prime (n8 bytes LE), u32 nWitness
/// section 2 (data):   nWitness values, n8 bytes LE each, standard (non-Montgomery) form
/// ```
///
/// The prime is `F`'s modulus, so the file records which curve it was computed for (BN254 or
/// BLS12-381); [`parse_wtns_as`], snarkjs, rapidsnark and groth16-zorch read it.
pub fn wtns_bytes<F: PrimeField>(witness: &[F]) -> Vec<u8> {
    use ark_ff::BigInteger;
    let prime = F::MODULUS.to_bytes_le();
    let n8 = prime.len();

    let mut header = Vec::with_capacity(8 + n8);
    header.extend((n8 as u32).to_le_bytes());
    header.extend(&prime);
    header.extend((witness.len() as u32).to_le_bytes());

    let mut out = Vec::with_capacity(12 + 2 * 12 + header.len() + witness.len() * n8);
    out.extend(WTNS_MAGIC);
    out.extend(2u32.to_le_bytes());
    out.extend(2u32.to_le_bytes());
    out.extend(WTNS_SEC_HEADER.to_le_bytes());
    out.extend((header.len() as u64).to_le_bytes());
    out.extend(header);
    out.extend(WTNS_SEC_DATA.to_le_bytes());
    out.extend(((witness.len() * n8) as u64).to_le_bytes());
    for w in witness {
        out.extend(w.into_bigint().to_bytes_le());
    }
    out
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
