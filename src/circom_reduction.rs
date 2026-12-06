//! snarkjs QAP reduction for proving against a `.zkey` (§8, `native` feature).
//!
//! A snarkjs ceremony key's query points assume snarkjs's specific H-polynomial layout, which
//! differs from arkworks' default `LibsnarkReduction`. Proving with an imported zkey must use
//! this reduction, or the proof won't verify.
//!
//! Adapted from `ark-circom`'s `qap.rs` (arkworks-rs/circom-compat, MIT/Apache) to the
//! arkworks 0.6 `R1CSToQAP` trait (matrices passed as `&[Matrix]`, sequential iterators
//! instead of rayon).

use ark_ec::pairing::Pairing;
use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{evaluate_constraint, LibsnarkReduction, R1CSToQAP};
use ark_groth16::{Groth16, ProvingKey, Proof};
use ark_poly::EvaluationDomain;
use ark_relations::gr1cs::{ConstraintSystemRef, Matrix, SynthesisError};
use ark_std::UniformRand;

use crate::error::Error;
use crate::r1cs::ConstraintMatrices;

/// Prove against an imported ceremony CRS + matrices using snarkjs's reduction (§8). The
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
        matrices: &[Matrix<F>],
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

