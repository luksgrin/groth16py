//! snarkjs/circom QAP reduction (§8).
//!
//! Groth16's H query depends on how the prover turns the R1CS into a QAP. arkworks' default
//! `LibsnarkReduction` divides by the vanishing polynomial and commits to the quotient's
//! coefficients (`H_i = τ^i·Z(τ)/δ`). snarkjs, rapidsnark and groth16-zorch instead evaluate
//! `A·B − C` on the odd points of a domain twice the size and commit with
//! `H_i = L_{2i+1}(τ)/δ` (the Lagrange basis of that double domain). A key can therefore only be
//! proven with the reduction it was generated for:
//!
//! - imported snarkjs `.zkey` ceremony keys are proven with [`CircomReduction`];
//! - since groth16py 0.4, native `setup` / `setup_circom` also generate their parameters with
//!   [`CircomReduction`], so the same key can be exported as a `.zkey` and proven by
//!   snarkjs-compatible provers (see [`crate::zkey_export`]). Keys saved by earlier versions keep
//!   proving with `LibsnarkReduction`.
//!
//! The FFT domains use **snarkjs's roots of unity** (`ffjavascript`: `w = nqr^t`, `nqr` the
//! smallest quadratic non-residue), not arkworks' `TWO_ADIC_ROOT_OF_UNITY`: the domain points a
//! constraint is assigned to must agree between the key and every prover. On BN254 the two
//! roots coincide (`nqr = 5` is also arkworks' generator); on BLS12-381 they differ
//! (`nqr = 5` vs arkworks' generator `7`).
//!
//! Adapted from `ark-circom`'s `qap.rs` (arkworks-rs/circom-compat, MIT/Apache) to the
//! arkworks 0.6 `R1CSToQAP` trait, with the H basis made exactly snarkjs's.

use ark_ec::pairing::Pairing;
use ark_ff::{FftField, PrimeField};
use ark_groth16::r1cs_to_qap::{evaluate_constraint, R1CSToQAP};
use ark_groth16::{Groth16, Proof, ProvingKey};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_relations::gr1cs::{ConstraintSystemRef, Matrix, SynthesisError, R1CS_PREDICATE_LABEL};
use ark_std::UniformRand;

use crate::error::Error;
use crate::r1cs::ConstraintMatrices;

/// Prove against a CRS in the circom basis + matrices using snarkjs's reduction (§8). The
/// `witness` is the full assignment (index 0 == `1`), in the circuit's wire order.
pub fn prove_ceremony<E: Pairing>(
    pk: &ProvingKey<E>,
    matrices: &ConstraintMatrices<E::ScalarField>,
    witness: &[E::ScalarField],
) -> std::result::Result<Proof<E>, Error> {
    let mut rng = rand::thread_rng();
    let r = E::ScalarField::rand(&mut rng);
    let s = E::ScalarField::rand(&mut rng);
    // arkworks 0.6 takes the matrices as a slice `[A, B, ...]`; this reduction reads only A and
    // B (C is implied by A·B on a satisfying witness).
    let ab = [matrices.a.clone(), matrices.b.clone()];
    Groth16::<E, CircomReduction>::create_proof_with_reduction_and_matrices(
        pk,
        r,
        s,
        &ab,
        matrices.num_instance_variables,
        matrices.num_constraints,
        witness,
    )
    .map_err(|e| Error::Setup(format!("ceremony proving failed: {e}")))
}

/// The primitive `2^TWO_ADICITY`-th root of unity snarkjs uses for `F`: `nqr^t`, where `nqr`
/// is the smallest quadratic non-residue (ffjavascript `wasm_field1.js` / `fft.js`) and
/// `t = (p − 1) / 2^s`.
pub fn snarkjs_two_adic_root<F: PrimeField>() -> F {
    let mut nqr = F::from(2u64);
    while nqr.legendre().is_qr() {
        nqr += F::one();
    }
    nqr.pow(F::TRACE)
}

/// The radix-2 evaluation domain of size `>= num_coeffs` with snarkjs's generator.
pub fn snarkjs_domain<F: PrimeField>(num_coeffs: usize) -> Result<Radix2EvaluationDomain<F>, SynthesisError> {
    let mut domain =
        Radix2EvaluationDomain::<F>::new(num_coeffs).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    let log = domain.log_size_of_group;
    let mut gen = snarkjs_two_adic_root::<F>();
    for _ in log..<F as FftField>::TWO_ADICITY {
        gen.square_in_place();
    }
    domain.group_gen = gen;
    domain.group_gen_inv = gen.inverse().ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
    Ok(domain)
}

/// snarkjs's witness map: it precomputes the Lagrange form of the powers-of-tau bases in a
/// domain twice as large; the witness map is `(AB − C)` evaluated on the odd points there.
pub struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    /// As `LibsnarkReduction`'s (public inputs as extra `A` rows after the constraints), but on
    /// snarkjs's domain.
    #[allow(clippy::type_complexity)]
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        let matrices = cs.to_matrices()?;
        let matrices = matrices
            .get(R1CS_PREDICATE_LABEL)
            .ok_or(SynthesisError::PredicateNotFound)?;
        let num_constraints = cs.num_constraints();
        let num_inputs = cs.num_instance_variables();
        let domain = snarkjs_domain::<F>(num_constraints + num_inputs)?;
        let domain_size = domain.size();

        let zt = domain.evaluate_vanishing_polynomial(*t);
        let u = domain.evaluate_all_lagrange_coefficients(*t);

        let qap_num_variables = (num_inputs - 1) + cs.num_witness_variables();
        let mut a = vec![F::zero(); qap_num_variables + 1];
        let mut b = vec![F::zero(); qap_num_variables + 1];
        let mut c = vec![F::zero(); qap_num_variables + 1];

        a[..num_inputs].copy_from_slice(&u[num_constraints..num_constraints + num_inputs]);
        for (i, u_i) in u.iter().enumerate().take(num_constraints) {
            for &(ref coeff, index) in &matrices[0][i] {
                a[index] += &(*u_i * coeff);
            }
            for &(ref coeff, index) in &matrices[1][i] {
                b[index] += &(*u_i * coeff);
            }
            for &(ref coeff, index) in &matrices[2][i] {
                c[index] += &(*u_i * coeff);
            }
        }
        Ok((a, b, c, zt, qap_num_variables, domain_size))
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &[Matrix<F>],
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let zero = F::zero();
        let domain = snarkjs_domain::<F>(num_constraints + num_inputs)?;
        let domain_size = domain.size();

        let mut a = vec![zero; domain_size];
        let mut b = vec![zero; domain_size];

        for i in 0..num_constraints {
            a[i] = evaluate_constraint(&matrices[0][i], full_assignment);
            b[i] = evaluate_constraint(&matrices[1][i], full_assignment);
        }
        for i in 0..num_inputs {
            a[num_constraints + i] = full_assignment[i];
        }

        let mut c = vec![zero; domain_size];
        for i in 0..num_constraints {
            c[i] = a[i] * b[i];
        }

        domain.ifft_in_place(&mut a);
        domain.ifft_in_place(&mut b);

        // Shift onto the odd points of the double domain: multiply coefficient i by w_{2n}^i.
        let root_of_unity = snarkjs_domain::<F>(2 * domain_size)?.group_gen;
        Radix2EvaluationDomain::<F>::distribute_powers_and_mul_by_const(&mut a, root_of_unity, F::one());
        Radix2EvaluationDomain::<F>::distribute_powers_and_mul_by_const(&mut b, root_of_unity, F::one());

        domain.fft_in_place(&mut a);
        domain.fft_in_place(&mut b);

        let mut ab = domain.mul_polynomials_in_evaluation_domain(&a, &b);
        drop(a);
        drop(b);

        domain.ifft_in_place(&mut c);
        Radix2EvaluationDomain::<F>::distribute_powers_and_mul_by_const(&mut c, root_of_unity, F::one());
        domain.fft_in_place(&mut c);

        for (ab_i, c_i) in ab.iter_mut().zip(c) {
            *ab_i -= &c_i;
        }
        Ok(ab)
    }

    /// `H_i = L_{2i+1}(τ)/δ` for `i < n`, with `L_k` the Lagrange basis of the double domain
    /// (size `2n`): exactly the points snarkjs's `zkey new` takes from the powers of tau.
    ///
    /// `L_k(τ) = (1/2n)·Σ_{j<2n} (τ·w^{-k})^j`, i.e. the inverse FFT of `[τ^0, …, τ^{2n−1}]`.
    /// (`ark-circom` used only `2n − 1` powers, which gives a different — though, for a
    /// satisfying witness, equally valid — basis that no snarkjs-made key would have.)
    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        _: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        let n = max_power + 1;
        let domain = snarkjs_domain::<F>(2 * n)?;
        let mut scalars = Vec::with_capacity(2 * n);
        let mut power = delta_inverse;
        for _ in 0..2 * n {
            scalars.push(power);
            power *= t;
        }
        domain.ifft_in_place(&mut scalars);
        Ok(scalars.into_iter().skip(1).step_by(2).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{Field, One, Zero};

    #[test]
    fn bn254_snarkjs_root_is_arkworks_root() {
        // Imported BN254 zkeys were proven on arkworks' domain before 0.4; the snarkjs root
        // must be the same element so that their proofs are unchanged.
        type F = ark_bn254::Fr;
        assert_eq!(snarkjs_two_adic_root::<F>(), <F as FftField>::TWO_ADIC_ROOT_OF_UNITY);
    }

    #[test]
    fn bls12_381_snarkjs_root_differs_from_arkworks_root() {
        type F = ark_bls12_381::Fr;
        let w = snarkjs_two_adic_root::<F>();
        assert_ne!(w, <F as FftField>::TWO_ADIC_ROOT_OF_UNITY);
        // ...but it is a primitive 2^s-th root of unity.
        let mut x = w;
        for _ in 0..<F as FftField>::TWO_ADICITY - 1 {
            x.square_in_place();
        }
        assert_eq!(x, -F::one());
        // nqr = 5 (ffjavascript), so w = 5^t.
        assert_eq!(w, F::from(5u64).pow(F::TRACE));
    }

    #[test]
    fn h_query_is_lagrange_on_odd_points() {
        type F = ark_bls12_381::Fr;
        let mut rng = ark_std::test_rng();
        let t = F::rand(&mut rng);
        let d = F::rand(&mut rng);
        let n = 8;
        let h = CircomReduction::h_query_scalars::<F, Radix2EvaluationDomain<F>>(n - 1, t, F::zero(), d)
            .unwrap();
        let lagrange = snarkjs_domain::<F>(2 * n).unwrap().evaluate_all_lagrange_coefficients(t);
        assert_eq!(h.len(), n);
        for i in 0..n {
            assert_eq!(h[i], lagrange[2 * i + 1] * d);
        }
    }
}
