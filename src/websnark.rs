//! websnark / snarkjs-0.1.x Groth16 prover (§8, `native` feature).
//!
//! Proves against an imported legacy websnark CRS (the deployed Tornado setup). The crux:
//! websnark's FFT uses the field **generator g=7** for its root of unity, whereas arkworks
//! uses g=5 — so H must be computed on the g=7 domain, and the stock arkworks `R1CSToQAP`
//! reductions (which bake in the g=5 domain) cannot be used. We therefore build the proof
//! directly: a manual g=7 NTT for H, then explicit MSMs. Verified against websnark's own
//! `calcH` output and the deployed on-chain verifier.

use std::str::FromStr;

use ark_bn254::{Bn254, Fr, G1Affine, G1Projective, G2Projective};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::Field;
use ark_groth16::{Proof, ProvingKey};
use ark_relations::r1cs::ConstraintMatrices;
use ark_std::UniformRand;
use num_bigint::BigUint;

use crate::error::{Error, Result};

/// websnark's two-adic (2^28) root of unity for bn254 `Fr`, from FFT generator **g=7**
/// (`websnark/src/bn128.js`: `buildFFT(..., bigInt(7))`). The FFT root defines the QAP
/// interpolation domain, so the prover must use the *same* generator the setup did.
const WEBSNARK_ROOT_2_28: &str =
    "1748695177688661943023146337482803886740723238769601073607632802312037301404";

/// Which FFT domain a legacy CRS was built on. websnark's own setup uses **g=7**; snarkjs
/// `setup_groth` (`polfield.js`) uses **g=5** (arkworks' native root). Since the generator is
/// not stored in the key, [`prove_websnark`] tries both and keeps the one that verifies.
#[derive(Clone, Copy)]
enum Domain {
    /// websnark FFT generator g=7 — the deployed Tornado CRS.
    G7,
    /// snarkjs/arkworks two-adic root (generator g=5) — a stock `snarkjs setup` CRS.
    G5,
}

impl Domain {
    /// The 2^28 root of unity for this domain.
    fn root_2_28(self) -> Fr {
        match self {
            Domain::G7 => Fr::from(BigUint::from_str(WEBSNARK_ROOT_2_28).unwrap()),
            Domain::G5 => <Fr as ark_ff::FftField>::TWO_ADIC_ROOT_OF_UNITY,
        }
    }
}

/// The primitive `n`-th root of unity for `domain` (`n` a power of two, `n <= 2^28`).
fn root_of_order(domain: Domain, n: usize) -> Fr {
    let mut w = domain.root_2_28();
    for _ in 0..(28 - n.trailing_zeros()) {
        w = w.square();
    }
    w
}

/// In-place iterative NTT over `Fr` (natural order), matching websnark's FFT. `root` is the
/// order-`a.len()` root of unity; `inverse` runs the inverse transform (with the 1/n scaling).
fn ntt(a: &mut [Fr], root: Fr, inverse: bool) {
    let n = a.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut length = 2;
    while length <= n {
        let mut wlen = root.pow([(n / length) as u64]);
        if inverse {
            wlen = wlen.inverse().unwrap();
        }
        let half = length / 2;
        let mut i = 0;
        while i < n {
            let mut wv = Fr::ONE;
            for k in i..i + half {
                let u = a[k];
                let v = a[k + half] * wv;
                a[k] = u + v;
                a[k + half] = u - v;
                wv *= wlen;
            }
            i += length;
        }
        length <<= 1;
    }
    if inverse {
        let ninv = Fr::from(n as u64).inverse().unwrap();
        for x in a.iter_mut() {
            *x *= ninv;
        }
    }
}

fn eval_lc(lc: &[(Fr, usize)], w: &[Fr]) -> Fr {
    lc.iter().map(|(c, s)| *c * w[*s]).sum()
}

/// H coefficients (length = domain size): the top-N coefficients of `A·B` on `domain`, with the
/// public-input rows appended to A (B's input rows are zero, per `polsB`). C is omitted because
/// `deg C < n`, so `C.slice(n) == 0` and `(AB-C).slice(n) == AB.slice(n)` (matches snarkjs).
fn compute_h(domain: Domain, matrices: &ConstraintMatrices<Fr>, witness: &[Fr]) -> Vec<Fr> {
    let nc = matrices.num_constraints;
    let ni = matrices.num_instance_variables;
    let n = (nc + ni).next_power_of_two();

    let mut a = vec![Fr::from(0u64); n];
    let mut b = vec![Fr::from(0u64); n];
    for c in 0..nc {
        a[c] = eval_lc(&matrices.a[c], witness);
        b[c] = eval_lc(&matrices.b[c], witness);
    }
    for i in 0..ni {
        a[nc + i] = witness[i];
    }

    let wn = root_of_order(domain, n);
    ntt(&mut a, wn, true);
    ntt(&mut b, wn, true);
    a.resize(2 * n, Fr::from(0u64));
    b.resize(2 * n, Fr::from(0u64));
    let w2n = root_of_order(domain, 2 * n);
    ntt(&mut a, w2n, false);
    ntt(&mut b, w2n, false);
    let mut ab: Vec<Fr> = a.iter().zip(b.iter()).map(|(x, y)| *x * y).collect();
    ntt(&mut ab, w2n, true);
    ab[n..].to_vec()
}

fn msm1(bases: &[G1Affine], scalars: &[Fr]) -> Result<G1Projective> {
    if bases.len() < scalars.len() {
        return Err(Error::Setup("legacy prove: query shorter than assignment".into()));
    }
    Ok(G1Projective::msm_unchecked(&bases[..scalars.len()], scalars))
}

/// Groth16 proof against a legacy CRS on a specific FFT `domain` (§8) — standard construction.
fn prove_on_domain(
    domain: Domain,
    pk: &ProvingKey<Bn254>,
    matrices: &ConstraintMatrices<Fr>,
    witness: &[Fr],
    r: Fr,
    s: Fr,
) -> Result<Proof<Bn254>> {
    let ni = matrices.num_instance_variables;
    let h = compute_h(domain, matrices, witness);

    // A = alpha + <a_query, w> + r·delta1
    let a = (pk.vk.alpha_g1.into_group() + msm1(&pk.a_query, witness)? + pk.delta_g1 * r).into_affine();
    // B (G2) = beta2 + <b_g2_query, w> + s·delta2
    let b2 = (pk.vk.beta_g2.into_group()
        + G2Projective::msm_unchecked(&pk.b_g2_query[..witness.len()], witness)
        + pk.vk.delta_g2 * s)
        .into_affine();
    // B (G1) = beta1 + <b_g1_query, w> + s·delta1 (only used inside C)
    let b1 = pk.beta_g1.into_group() + msm1(&pk.b_g1_query, witness)? + pk.delta_g1 * s;

    // C = <l_query, aux> + <h_query, h> + s·A + r·B1 - r·s·delta1
    let aux = &witness[ni..];
    let c = (msm1(&pk.l_query, aux)?
        + msm1(&pk.h_query, &h)?
        + a * s
        + b1 * r
        - pk.delta_g1 * (r * s))
        .into_affine();

    Ok(Proof { a, b: b2, c })
}

/// Prove against a legacy CRS (§8). The FFT generator (websnark g=7 vs snarkjs/arkworks g=5) is
/// not recorded in the key, so we construct a proof on each domain and return the one that
/// verifies against the key's own verifying key — deterministic, and correct for either origin.
pub fn prove_websnark(
    pk: &ProvingKey<Bn254>,
    matrices: &ConstraintMatrices<Fr>,
    witness: &[Fr],
) -> Result<Proof<Bn254>> {
    let ni = matrices.num_instance_variables;
    if witness.len() < ni {
        return Err(Error::Setup("legacy prove: witness shorter than instance".into()));
    }
    // Public inputs for the self-check: the instance assignment minus the leading `1`.
    let public = &witness[1..ni];
    let pvk = ark_groth16::prepare_verifying_key(&pk.vk);

    let mut rng = rand::thread_rng();
    let r = Fr::rand(&mut rng);
    let s = Fr::rand(&mut rng);

    let mut last_err = None;
    for domain in [Domain::G7, Domain::G5] {
        let proof = prove_on_domain(domain, pk, matrices, witness, r, s)?;
        match ark_groth16::Groth16::<Bn254>::verify_proof(&pvk, &proof, public) {
            Ok(true) => return Ok(proof),
            Ok(false) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(Error::Setup(format!(
        "legacy prove: proof did not verify on either FFT domain (g=7/g=5){}",
        last_err.map(|e| format!(": {e}")).unwrap_or_default()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websnark_root_is_primitive() {
        // root_of_order(n)^n == 1 and it is not an (n/2)-th root — i.e. a primitive n-th root.
        for domain in [Domain::G7, Domain::G5] {
            for k in 1..=16u32 {
                let n = 1usize << k;
                let w = root_of_order(domain, n);
                assert_eq!(w.pow([n as u64]), Fr::ONE, "root^n == 1 for n=2^{k}");
                assert_ne!(w.pow([(n / 2) as u64]), Fr::ONE, "root has order n for n=2^{k}");
            }
        }
    }

    #[test]
    fn ntt_roundtrips() {
        let n = 32;
        let root = root_of_order(Domain::G7, n);
        let orig: Vec<Fr> = (0..n).map(|i| Fr::from((i * i + 7) as u64)).collect();
        let mut a = orig.clone();
        ntt(&mut a, root, false);
        assert_ne!(a, orig);
        ntt(&mut a, root, true);
        assert_eq!(a, orig, "inverse NTT undoes NTT");
    }
}
