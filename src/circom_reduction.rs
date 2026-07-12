//! snarkjs QAP reduction for proving against a `.zkey` (§8, `native` feature).
//!
//! A snarkjs ceremony key's query points assume snarkjs's specific H-polynomial layout, which
//! differs from arkworks' default `LibsnarkReduction`. Proving with an imported zkey must use
//! this reduction, or the proof won't verify.
//!
//! Adapted from `ark-circom`'s `qap.rs` (arkworks-rs/circom-compat, MIT/Apache) to the
//! arkworks 0.5 `R1CSToQAP` trait (`ConstraintMatrices` instead of the git-HEAD `&[Matrix]`,
//! and sequential iterators instead of rayon).

use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{evaluate_constraint, LibsnarkReduction, R1CSToQAP};
use ark_groth16::{Groth16, ProvingKey, Proof};
use ark_poly::EvaluationDomain;
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, SynthesisError};
use ark_std::UniformRand;

use crate::error::Error;

/// Prove against an imported ceremony CRS + matrices using snarkjs's reduction (§8). The
/// `witness` is the full assignment (index 0 == `1`), in the circuit's wire order.
pub fn prove_ceremony(
    pk: &ProvingKey<Bn254>,
    matrices: &ConstraintMatrices<Fr>,
    witness: &[Fr],
) -> std::result::Result<Proof<Bn254>, Error> {
    let mut rng = rand::thread_rng();
    let r = Fr::rand(&mut rng);
    let s = Fr::rand(&mut rng);
    Groth16::<Bn254, CircomReduction>::create_proof_with_reduction_and_matrices(
        pk,
        r,
        s,
        matrices,
        matrices.num_instance_variables,
        matrices.num_constraints,
        witness,
    )
    .map_err(|e| Error::Setup(format!("ceremony proving failed: {e}")))
}


/// snarkjs's witness map: it precomputes the Lagrange form of the powers-of-tau bases in a
/// domain twice as large; the witness map is the odd coefficients of `(AB - C)` there.
pub struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    #[allow(clippy::type_complexity)]
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        LibsnarkReduction::instance_map_with_evaluation::<F, D>(cs, t)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let zero = F::zero();
        let domain =
            D::new(num_constraints + num_inputs).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let domain_size = domain.size();

        let mut a = vec![zero; domain_size];
        let mut b = vec![zero; domain_size];

        for i in 0..num_constraints {
            a[i] = evaluate_constraint(&matrices.a[i], full_assignment);
            b[i] = evaluate_constraint(&matrices.b[i], full_assignment);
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

        let root_of_unity = {
            let domain_double =
                D::new(2 * domain_size).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
            domain_double.element(1)
        };
        D::distribute_powers_and_mul_by_const(&mut a, root_of_unity, F::one());
        D::distribute_powers_and_mul_by_const(&mut b, root_of_unity, F::one());

        domain.fft_in_place(&mut a);
        domain.fft_in_place(&mut b);

        let mut ab = domain.mul_polynomials_in_evaluation_domain(&a, &b);
        drop(a);
        drop(b);

        domain.ifft_in_place(&mut c);
        D::distribute_powers_and_mul_by_const(&mut c, root_of_unity, F::one());
        domain.fft_in_place(&mut c);

        for (ab_i, c_i) in ab.iter_mut().zip(c) {
            *ab_i -= &c_i;
        }
        Ok(ab)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        _: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        // The usual H query has domain-1 powers; Z has domain powers; so HZ has 2*domain-1.
        let mut scalars = (0..2 * max_power + 1)
            .map(|i| delta_inverse * t.pow([i as u64]))
            .collect::<Vec<_>>();
        let domain = D::new(scalars.len()).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        domain.ifft_in_place(&mut scalars);
        Ok(scalars.into_iter().skip(1).step_by(2).collect())
    }
}

/// The witness map used by **websnark / snarkjs 0.1.x** (the Tornado-era prover). Its H
/// polynomial is the *top N coefficients* of `A·B` — evaluate A, B on the size-`2N` domain
/// (the `2N`-th roots of unity), multiply pointwise, interpolate, and take coefficients
/// `N..2N`. Crucially it does **not** append the public-input assignment rows that
/// `LibsnarkReduction`/`CircomReduction` add. This matches the H query stored in the deployed
/// websnark `.bin` (which has `domainSize-1` points; we pad the extra coefficient with the
/// identity in the importer).
pub struct WebsnarkReduction;

impl R1CSToQAP for WebsnarkReduction {
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        // Only used at setup, which we never do for an imported websnark key.
        LibsnarkReduction::instance_map_with_evaluation::<F, D>(cs, t)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        _num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let domain = D::new(num_constraints).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let n = domain.size();

        // A, B evaluated at the constraint (Lagrange) points; no input rows appended.
        let mut a = vec![F::zero(); n];
        let mut b = vec![F::zero(); n];
        for i in 0..num_constraints {
            a[i] = evaluate_constraint(&matrices.a[i], full_assignment);
            b[i] = evaluate_constraint(&matrices.b[i], full_assignment);
        }

        // Coefficients of A(x), B(x).
        let mut a = domain.ifft(&a);
        let mut b = domain.ifft(&b);

        // Evaluate on the 2N domain, multiply, interpolate -> coefficients of A·B (degree < 2N).
        let domain2 = D::new(2 * n).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        a.resize(domain2.size(), F::zero());
        b.resize(domain2.size(), F::zero());
        domain2.fft_in_place(&mut a);
        domain2.fft_in_place(&mut b);
        let mut ab: Vec<F> = a.iter().zip(b.iter()).map(|(x, y)| *x * y).collect();
        domain2.ifft_in_place(&mut ab);

        // H = the top N coefficients of A·B.
        Ok(ab[n..].to_vec())
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        zt: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        LibsnarkReduction::h_query_scalars::<F, D>(max_power, t, zt, delta_inverse)
    }
}

/// Prove against an imported legacy websnark / snarkjs-0.1.x CRS using [`WebsnarkReduction`].
pub fn prove_legacy(
    pk: &ProvingKey<Bn254>,
    matrices: &ConstraintMatrices<Fr>,
    witness: &[Fr],
) -> std::result::Result<Proof<Bn254>, Error> {
    let mut rng = rand::thread_rng();
    let r = Fr::rand(&mut rng);
    let s = Fr::rand(&mut rng);
    Groth16::<Bn254, WebsnarkReduction>::create_proof_with_reduction_and_matrices(
        pk,
        r,
        s,
        matrices,
        matrices.num_instance_variables,
        matrices.num_constraints,
        witness,
    )
    .map_err(|e| Error::Setup(format!("legacy proving failed: {e}")))
}
