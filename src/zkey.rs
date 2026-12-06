//! snarkjs Groth16 `.zkey` (ceremony proving key) import — pure Rust (§8, `native` feature).
//!
//! Parses a snarkjs `.zkey` into an `ark_groth16::ProvingKey<Bn254>` (the ceremony CRS) plus
//! the constraint matrices needed to prove. Proving against this key produces proofs that
//! verify under the ceremony's verifying key (the production path, §8), not the toxic-waste
//! single-party `setup`.
//!
//! Adapted from `ark-circom` (arkworks-rs/circom-compat, MIT/Apache — GPL-compatible) for
//! arkworks 0.5/0.6. The load-bearing subtlety is the field encoding: snarkjs stores curve
//! coordinates in **Montgomery form**, so we set them via `Fq::new_unchecked` (no extra
//! multiply by R), and coefficients are stored times `R^2`, undone in `deserialize_fr`.

use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom};

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInt, PrimeField, Zero};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_serialize::CanonicalDeserialize;
use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::{Error, Result};
use crate::r1cs::ConstraintMatrices;

type BigInteger = BigInt<4>; // BN254 field elements are 256-bit

fn err<E: std::fmt::Display>(e: E) -> Error {
    Error::Setup(format!("zkey: {e}"))
}

/// Parse a snarkjs Groth16 `.zkey` into `(ProvingKey, ConstraintMatrices)`.
pub fn read_zkey(bytes: &[u8]) -> Result<(ProvingKey<Bn254>, ConstraintMatrices<Fr>)> {
    let (pk, matrices, _) = read_zkey_full(bytes)?;
    Ok((pk, matrices))
}

/// [`read_zkey`], plus the raw bytes of the contributions section (10), if present, so that a
/// `.zkey` re-export ([`crate::zkey_export`]) can reproduce the ceremony transcript.
#[allow(clippy::type_complexity)]
pub fn read_zkey_full(
    bytes: &[u8],
) -> Result<(ProvingKey<Bn254>, ConstraintMatrices<Fr>, Option<Vec<u8>>)> {
    let mut cur = Cursor::new(bytes);
    let mut bin = BinFile::new(&mut cur)?;
    let pk = bin.proving_key()?;
    let matrices = bin.matrices()?;
    let mpc = bin.raw_section(10)?;
    Ok((pk, matrices, mpc))
}

#[derive(Clone)]
struct Section {
    position: u64,
    size: usize,
}

struct BinFile<'a, R> {
    sections: HashMap<u32, Vec<Section>>,
    reader: &'a mut R,
}

impl<'a, R: Read + Seek> BinFile<'a, R> {
    fn new(reader: &'a mut R) -> Result<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic).map_err(err)?;
        if &magic != b"zkey" {
            return Err(Error::Setup("not a .zkey file (bad magic)".into()));
        }
        let _version = reader.read_u32::<LittleEndian>().map_err(err)?;
        let num_sections = reader.read_u32::<LittleEndian>().map_err(err)?;

        let mut sections = HashMap::new();
        for _ in 0..num_sections {
            let id = reader.read_u32::<LittleEndian>().map_err(err)?;
            let len = reader.read_u64::<LittleEndian>().map_err(err)?;
            sections.entry(id).or_insert_with(Vec::new).push(Section {
                position: reader.stream_position().map_err(err)?,
                size: len as usize,
            });
            reader.seek(SeekFrom::Current(len as i64)).map_err(err)?;
        }
        Ok(Self { sections, reader })
    }

    fn section(&self, id: u32) -> Result<Section> {
        self.sections
            .get(&id)
            .and_then(|v| v.first())
            .cloned()
            .ok_or_else(|| Error::Setup(format!("zkey missing section {id}")))
    }

    fn seek(&mut self, id: u32) -> Result<()> {
        let pos = self.section(id)?.position;
        self.reader.seek(SeekFrom::Start(pos)).map_err(err)?;
        Ok(())
    }

    fn raw_section(&mut self, id: u32) -> Result<Option<Vec<u8>>> {
        let Some(sec) = self.sections.get(&id).and_then(|v| v.first()).cloned() else {
            return Ok(None);
        };
        self.reader.seek(SeekFrom::Start(sec.position)).map_err(err)?;
        let mut buf = vec![0u8; sec.size];
        self.reader.read_exact(&mut buf).map_err(err)?;
        Ok(Some(buf))
    }

    fn header(&mut self) -> Result<HeaderGroth> {
        self.seek(2)?;
        HeaderGroth::read(&mut self.reader)
    }

    fn proving_key(&mut self) -> Result<ProvingKey<Bn254>> {
        let h = self.header()?;

        self.seek(3)?;
        let ic = deserialize_g1_vec(self.reader, h.n_public + 1)?;
        self.seek(5)?;
        let a_query = deserialize_g1_vec(self.reader, h.n_vars)?;
        self.seek(6)?;
        let b_g1_query = deserialize_g1_vec(self.reader, h.n_vars)?;
        self.seek(7)?;
        let b_g2_query = deserialize_g2_vec(self.reader, h.n_vars)?;
        self.seek(8)?;
        let l_query = deserialize_g1_vec(self.reader, h.n_vars - h.n_public - 1)?;
        self.seek(9)?;
        let h_query = deserialize_g1_vec(self.reader, h.domain_size as usize)?;

        let vk = VerifyingKey::<Bn254> {
            alpha_g1: h.vk.alpha_g1,
            beta_g2: h.vk.beta_g2,
            gamma_g2: h.vk.gamma_g2,
            delta_g2: h.vk.delta_g2,
            gamma_abc_g1: ic,
        };
        Ok(ProvingKey {
            vk,
            beta_g1: h.vk.beta_g1,
            delta_g1: h.vk.delta_g1,
            a_query,
            b_g1_query,
            b_g2_query,
            h_query,
            l_query,
        })
    }

    /// The A/B constraint matrices (§ "do we need r1cs or wasm — both"): from section 4's
    /// coefficient triples, built into an arkworks `ConstraintMatrices` for proving.
    fn matrices(&mut self) -> Result<ConstraintMatrices<Fr>> {
        let h = self.header()?;
        self.seek(4)?;
        let num_coeffs = self.reader.read_u32::<LittleEndian>().map_err(err)?;

        let mut ab: Vec<Vec<Vec<(Fr, usize)>>> = vec![vec![vec![]; h.domain_size as usize]; 2];
        let mut max_constraint = 0u32;
        for _ in 0..num_coeffs {
            let matrix = self.reader.read_u32::<LittleEndian>().map_err(err)?;
            let constraint = self.reader.read_u32::<LittleEndian>().map_err(err)?;
            let signal = self.reader.read_u32::<LittleEndian>().map_err(err)?;
            let value = deserialize_fr(&mut self.reader)?;
            max_constraint = max_constraint.max(constraint);
            ab[matrix as usize][constraint as usize].push((value, signal as usize));
        }

        // snarkjs includes the public-input constraints; arkworks adds them itself, so drop.
        let num_constraints = max_constraint as usize - h.n_public;
        for m in ab.iter_mut() {
            m.truncate(num_constraints);
        }
        let a = ab[0].clone();
        let b = ab[1].clone();
        let a_num_non_zero = a.iter().map(|r| r.len()).sum();
        let b_num_non_zero = b.iter().map(|r| r.len()).sum();

        Ok(ConstraintMatrices {
            num_instance_variables: h.n_public + 1,
            num_witness_variables: h.n_vars - h.n_public,
            num_constraints,
            a_num_non_zero,
            b_num_non_zero,
            c_num_non_zero: 0,
            a,
            b,
            c: vec![],
        })
    }
}

struct ZVerifyingKey {
    alpha_g1: G1Affine,
    beta_g1: G1Affine,
    beta_g2: G2Affine,
    gamma_g2: G2Affine,
    delta_g1: G1Affine,
    delta_g2: G2Affine,
}

struct HeaderGroth {
    n_vars: usize,
    n_public: usize,
    domain_size: u32,
    vk: ZVerifyingKey,
}

impl HeaderGroth {
    fn read<R: Read>(mut reader: &mut R) -> Result<Self> {
        let n8q = u32::deserialize_uncompressed(&mut reader).map_err(err)?;
        let mut q = vec![0u8; n8q as usize];
        reader.read_exact(&mut q).map_err(err)?;
        let q = num_bigint::BigUint::from_bytes_le(&q);
        let bn254_q: num_bigint::BigUint = Fq::MODULUS.into();
        if q != bn254_q {
            return Err(Error::Curve(
                "this .zkey is not over BN254 (import_zkey supports BN254 keys only)".into(),
            ));
        }
        let n8r = u32::deserialize_uncompressed(&mut reader).map_err(err)?;
        skip(&mut reader, n8r as usize)?; // r (scalar modulus)
        let n_vars = u32::deserialize_uncompressed(&mut reader).map_err(err)? as usize;
        let n_public = u32::deserialize_uncompressed(&mut reader).map_err(err)? as usize;
        let domain_size = u32::deserialize_uncompressed(&mut reader).map_err(err)?;
        let vk = ZVerifyingKey {
            alpha_g1: deserialize_g1(&mut reader)?,
            beta_g1: deserialize_g1(&mut reader)?,
            beta_g2: deserialize_g2(&mut reader)?,
            gamma_g2: deserialize_g2(&mut reader)?,
            delta_g1: deserialize_g1(&mut reader)?,
            delta_g2: deserialize_g2(&mut reader)?,
        };
        Ok(HeaderGroth {
            n_vars,
            n_public,
            domain_size,
            vk,
        })
    }
}

fn skip<R: Read>(reader: &mut R, n: usize) -> Result<()> {
    let mut buf = vec![0u8; n];
    reader.read_exact(&mut buf).map_err(err)
}

/// snarkjs stores coefficients times `R^2`; recover the field element.
fn deserialize_fr<R: Read>(reader: &mut R) -> Result<Fr> {
    let bigint = BigInteger::deserialize_uncompressed(reader).map_err(err)?;
    Ok(Fr::new_unchecked(Fr::new_unchecked(bigint).into_bigint()))
}

/// Coordinates are already in Montgomery form — set the internal repr directly (no `* R`).
fn deserialize_fq<R: Read>(reader: &mut R) -> Result<Fq> {
    let bigint = BigInteger::deserialize_uncompressed(reader).map_err(err)?;
    Ok(Fq::new_unchecked(bigint))
}

fn deserialize_fq2<R: Read>(reader: &mut R) -> Result<Fq2> {
    Ok(Fq2::new(deserialize_fq(reader)?, deserialize_fq(reader)?))
}

fn deserialize_g1<R: Read>(reader: &mut R) -> Result<G1Affine> {
    let x = deserialize_fq(reader)?;
    let y = deserialize_fq(reader)?;
    if x.is_zero() && y.is_zero() {
        Ok(G1Affine::identity())
    } else {
        Ok(G1Affine::new_unchecked(x, y))
    }
}

fn deserialize_g2<R: Read>(reader: &mut R) -> Result<G2Affine> {
    let x = deserialize_fq2(reader)?;
    let y = deserialize_fq2(reader)?;
    if x.is_zero() && y.is_zero() {
        Ok(G2Affine::identity())
    } else {
        Ok(G2Affine::new_unchecked(x, y))
    }
}

fn deserialize_g1_vec<R: Read>(reader: &mut R, n: usize) -> Result<Vec<G1Affine>> {
    (0..n).map(|_| deserialize_g1(reader)).collect()
}

fn deserialize_g2_vec<R: Read>(reader: &mut R, n: usize) -> Result<Vec<G2Affine>> {
    (0..n).map(|_| deserialize_g2(reader)).collect()
}
