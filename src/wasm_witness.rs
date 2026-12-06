//! circom witness calculator over `wasmi` — pure Rust, no wasmer (§9.1, `native` feature).
//!
//! Runs circom's compiled `.wasm` witness calculator with a pure-Rust WASM **interpreter**
//! (`wasmi` — no native codegen, no wasmer, no C) to produce the full witness assignment.
//! This is the circom-2 witness-calculator protocol (as in snarkjs's `witness_calculator.js`
//! / ark-circom's `WitnessCalculator`) driven over wasmi as host glue (§1.1) — the `.wasm`
//! (emitted by [`crate::compile`]) does the computation.

use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;
use wasmi::{Engine, Instance, Linker, Module, Store, TypedFunc};

use crate::error::{Error, Result};

/// A flattened circom input: signal name → its values in row-major order.
pub type Inputs = Vec<(String, Vec<BigUint>)>;

/// FNV-1a 64-bit hash of a signal name — how circom maps input names to `(hMSB, hLSB)`.
fn fnv1a(name: &str) -> u64 {
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    for b in name.bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

/// The circom-2 witness-calculator exports we call.
struct Wtns {
    store: Store<()>,
    init: TypedFunc<i32, ()>,
    get_field_len: TypedFunc<(), i32>,
    get_raw_prime: Option<TypedFunc<(), ()>>,
    get_input_size: TypedFunc<(), i32>,
    get_input_signal_size: TypedFunc<(i32, i32), i32>,
    set_input: TypedFunc<(i32, i32, i32), ()>,
    write_shared: TypedFunc<(i32, i32), ()>,
    read_shared: TypedFunc<i32, i32>,
    get_witness_size: TypedFunc<(), i32>,
    get_witness: TypedFunc<i32, ()>,
}

macro_rules! export {
    ($inst:expr, $store:expr, $name:literal) => {
        $inst
            .get_typed_func(&$store, $name)
            .map_err(|e| Error::Witness(format!("wasm missing export `{}`: {e}", $name)))?
    };
}

impl Wtns {
    fn instantiate(wasm: &[u8]) -> Result<Self> {
        let engine = Engine::default();
        let module = Module::new(&engine, wasm)
            .map_err(|e| Error::Witness(format!("invalid witness wasm: {e}")))?;
        let mut store = Store::new(&engine, ());

        // circom's `runtime.*` imports are error/debug callbacks — no-ops for a valid witness.
        let mut linker = <Linker<()>>::new(&engine);
        let exception = wasmi::Func::wrap(&mut store, |_: i32| {});
        let print_err = wasmi::Func::wrap(&mut store, || {});
        let write_buf = wasmi::Func::wrap(&mut store, || {});
        let show_shared = wasmi::Func::wrap(&mut store, || {});
        let link = |linker: &mut Linker<()>, name: &str, f: wasmi::Func| -> Result<()> {
            linker
                .define("runtime", name, f)
                .map_err(|e| Error::Witness(format!("linking runtime.{name}: {e}")))?;
            Ok(())
        };
        link(&mut linker, "exceptionHandler", exception)?;
        link(&mut linker, "printErrorMessage", print_err)?;
        link(&mut linker, "writeBufferMessage", write_buf)?;
        link(&mut linker, "showSharedRWMemory", show_shared)?;

        let pre = linker
            .instantiate(&mut store, &module)
            .map_err(|e| Error::Witness(format!("instantiating witness wasm: {e}")))?;
        let instance: Instance = pre
            .start(&mut store)
            .map_err(|e| Error::Witness(format!("starting witness wasm: {e}")))?;

        Ok(Wtns {
            init: export!(instance, store, "init"),
            get_field_len: export!(instance, store, "getFieldNumLen32"),
            get_raw_prime: instance.get_typed_func(&store, "getRawPrime").ok(),
            get_input_size: export!(instance, store, "getInputSize"),
            get_input_signal_size: export!(instance, store, "getInputSignalSize"),
            set_input: export!(instance, store, "setInputSignal"),
            write_shared: export!(instance, store, "writeSharedRWMemory"),
            read_shared: export!(instance, store, "readSharedRWMemory"),
            get_witness_size: export!(instance, store, "getWitnessSize"),
            get_witness: export!(instance, store, "getWitness"),
            store,
        })
    }

    fn call<P: wasmi::WasmParams, R: wasmi::WasmResults>(
        &mut self,
        f: &TypedFunc<P, R>,
        p: P,
        what: &str,
    ) -> Result<R> {
        f.call(&mut self.store, p)
            .map_err(|e| Error::Witness(format!("witness wasm trapped in {what}: {e}")))
    }
}

/// Compute a BN254 witness by running the circom `.wasm` under wasmi (§9.1). See
/// [`generate_as`] for other curves.
pub fn generate(wasm: &[u8], inputs: &Inputs) -> Result<Vec<Fr>> {
    generate_as(wasm, inputs)
}

/// Compute the witness over the scalar field `F` by running the circom `.wasm` under wasmi.
///
/// The `.wasm`'s own prime (`getRawPrime`) must equal `F`'s modulus: a calculator compiled for
/// another curve is rejected rather than silently reduced.
pub fn generate_as<F: PrimeField>(wasm: &[u8], inputs: &Inputs) -> Result<Vec<F>> {
    let mut w = Wtns::instantiate(wasm)?;

    let init = w.init;
    w.call(&init, 0, "init")?;
    let get_field_len = w.get_field_len;
    let n32 = w.call(&get_field_len, (), "getFieldNumLen32")? as usize;

    if let Some(get_raw_prime) = w.get_raw_prime {
        w.call(&get_raw_prime, (), "getRawPrime")?;
        let read_shared = w.read_shared;
        let mut words = vec![0u32; n32];
        for (j, slot) in words.iter_mut().enumerate() {
            *slot = w.call(&read_shared, j as i32, "readSharedRWMemory")? as u32;
        }
        let prime = biguint_from_le_words(&words);
        let want: BigUint = F::MODULUS.into();
        if prime != want {
            return Err(Error::Curve(format!(
                "witness calculator was compiled for {} but the proving key's field is {}",
                crate::r1cs::describe_prime(&prime),
                crate::r1cs::describe_prime(&want)
            )));
        }
    }

    // Load inputs: for each value, write its n32 little-endian words to shared memory, then
    // announce it with setInputSignal(hMSB, hLSB, position). Track the total set so we can
    // reject missing input signals (circom's own calculator does the same check).
    let mut total_set = 0usize;
    for (name, values) in inputs {
        let h = fnv1a(name);
        let (h_msb, h_lsb) = ((h >> 32) as u32 as i32, (h & 0xffff_ffff) as u32 as i32);

        let get_input_signal_size = w.get_input_signal_size;
        let size = w.call(&get_input_signal_size, (h_msb, h_lsb), "getInputSignalSize")?;
        if size < 0 {
            return Err(Error::Witness(format!("unknown input signal `{name}`")));
        }
        if values.len() != size as usize {
            return Err(Error::Witness(format!(
                "input `{name}`: expected {size} values, got {}",
                values.len()
            )));
        }

        let write_shared = w.write_shared;
        let set_input = w.set_input;
        for (i, v) in values.iter().enumerate() {
            for (j, word) in to_le_words(v, n32).into_iter().enumerate() {
                w.call(&write_shared, (j as i32, word as i32), "writeSharedRWMemory")?;
            }
            w.call(&set_input, (h_msb, h_lsb, i as i32), "setInputSignal")?;
        }
        total_set += values.len();
    }

    // All declared input signals must have been provided.
    let get_input_size = w.get_input_size;
    let expected = w.call(&get_input_size, (), "getInputSize")? as usize;
    if total_set != expected {
        return Err(Error::Witness(format!(
            "incomplete inputs: circuit expects {expected} input signal values, {total_set} provided (a required input signal is missing)"
        )));
    }

    // Read out the witness.
    let get_witness_size = w.get_witness_size;
    let wsize = w.call(&get_witness_size, (), "getWitnessSize")? as usize;
    let get_witness = w.get_witness;
    let read_shared = w.read_shared;
    let mut witness = Vec::with_capacity(wsize);
    for i in 0..wsize {
        w.call(&get_witness, i as i32, "getWitness")?;
        let mut words = vec![0u32; n32];
        for (j, slot) in words.iter_mut().enumerate() {
            *slot = w.call(&read_shared, j as i32, "readSharedRWMemory")? as u32;
        }
        witness.push(F::from(biguint_from_le_words(&words)));
    }
    Ok(witness)
}

/// A field element as `n32` little-endian 32-bit words.
fn to_le_words(v: &BigUint, n32: usize) -> Vec<u32> {
    let bytes = v.to_bytes_le();
    let mut words = vec![0u32; n32];
    for (i, chunk) in bytes.chunks(4).enumerate() {
        if i >= n32 {
            break;
        }
        let mut w = [0u8; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        words[i] = u32::from_le_bytes(w);
    }
    words
}

/// Reassemble an integer from its little-endian 32-bit words.
fn biguint_from_le_words(words: &[u32]) -> BigUint {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    BigUint::from_bytes_le(&bytes)
}
