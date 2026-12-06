#!/usr/bin/env bash
# On-chain parity check (§11.4): emit the bytes-style verifier via groth16py's OWN Python
# API, deploy it to anvil, and confirm the deployed verifyProof agrees with the library —
# genuine proof -> true, tampered input -> false. This exercises the Fp2 swap and pairing
# ordering against the real EVM alt_bn128 precompiles, and (with vyper installed) the
# BLS12-381 Vyper verifier against anvil's EIP-2537 precompiles (Prague).
#
# Requires: foundry (anvil/forge/cast), uv (with the extension built via `uv run maturin
# develop`), jq, python3.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

VK="$ROOT/tests/fixtures/withdraw_verification_key.json"
PROOFJSON="$ROOT/tests/fixtures/withdraw_proof.json"
RPC=http://127.0.0.1:8545
# anvil dev account 0 (well-known, test-only key).
KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

# 1. Emit both verifier styles through the actual public API.
mkdir -p "$HERE/src"
( cd "$ROOT" && uv run python -c "
import groth16py
vk = groth16py.VerifyingKey.from_snarkjs_file('$VK')
open('$HERE/src/VerifierBytes.sol', 'w').write(vk.to_solidity(contract_name='VerifierBytes', style='bytes'))
open('$HERE/src/VerifierSnarkjs.sol', 'w').write(vk.to_solidity(contract_name='VerifierSnarkjs', style='snarkjs'))
" )

PROOF=$(jq -r .proof "$PROOFJSON")
INPUTS=$(jq -r '.public_inputs | join(",")' "$PROOFJSON")

# Derive the snarkjs (a, b, c) call args from the 8-word bytes proof (§6b): a=[w0,w1],
# b=[[w2,w3],[w4,w5]], c=[w6,w7].
read -r A B C < <(python3 -c "
p=bytes.fromhex('$PROOF'[2:] if '$PROOF'.startswith('0x') else '$PROOF')
w=[int.from_bytes(p[i*32:(i+1)*32],'big') for i in range(8)]
print(f'[{w[0]},{w[1]}]', f'[[{w[2]},{w[3]}],[{w[4]},{w[5]}]]', f'[{w[6]},{w[7]}]')
")

# 2. Start a throwaway anvil (Prague: alt_bn128 + the EIP-2537 BLS12-381 precompiles).
anvil --silent --hardfork prague &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null || true' EXIT
sleep 2

# Tampered inputs (first input + 1).
IFS=',' read -ra ARR <<< "$INPUTS"
ARR[0]=$(python3 -c "print(int('${ARR[0]}') + 1)")
BAD=$(IFS=,; echo "${ARR[*]}")

cd "$HERE"

# 3. bytes style: deploy and check genuine -> true, tampered -> false.
ADDR_B=$(forge create src/VerifierBytes.sol:VerifierBytes --rpc-url "$RPC" --private-key "$KEY" --broadcast --json | jq -r .deployedTo)
echo "deployed VerifierBytes at $ADDR_B"
OK=$(cast call --rpc-url "$RPC" "$ADDR_B" "verifyProof(bytes,uint256[6])(bool)" "$PROOF" "[$INPUTS]")
BAD_OK=$(cast call --rpc-url "$RPC" "$ADDR_B" "verifyProof(bytes,uint256[6])(bool)" "$PROOF" "[$BAD]")
echo "  bytes   genuine -> $OK, tampered -> $BAD_OK"
[ "$OK" = "true" ] && [ "$BAD_OK" = "false" ] || { echo "FAIL: bytes-style parity"; exit 1; }

# 4. snarkjs style: deploy and check the (a,b,c,input) ABI over the same proof.
ADDR_S=$(forge create src/VerifierSnarkjs.sol:VerifierSnarkjs --rpc-url "$RPC" --private-key "$KEY" --broadcast --json | jq -r .deployedTo)
echo "deployed VerifierSnarkjs at $ADDR_S"
SIG="verifyProof(uint256[2],uint256[2][2],uint256[2],uint256[6])(bool)"
OK_S=$(cast call --rpc-url "$RPC" "$ADDR_S" "$SIG" "$A" "$B" "$C" "[$INPUTS]")
BAD_S=$(cast call --rpc-url "$RPC" "$ADDR_S" "$SIG" "$A" "$B" "$C" "[$BAD]")
echo "  snarkjs genuine -> $OK_S, tampered -> $BAD_S"
[ "$OK_S" = "true" ] && [ "$BAD_S" = "false" ] || { echo "FAIL: snarkjs-style parity"; exit 1; }

# 5. Vyper (0.4.x) verifiers — the SAME proof must verify on both styles, proving the Vyper
#    emitter is byte-for-byte proof-compatible with the Solidity one. Skipped if vyper is absent.
VYPER=""
if command -v vyper >/dev/null 2>&1; then
    VYPER="vyper"
elif uv run vyper --version >/dev/null 2>&1; then
    VYPER="uv run vyper"
fi

if [ -n "$VYPER" ]; then
    ( cd "$ROOT" && uv run python -c "
import groth16py
vk = groth16py.VerifyingKey.from_snarkjs_file('$VK')
open('$HERE/src/VerifierBytesVy.vy', 'w').write(vk.to_vyper(style='bytes'))
open('$HERE/src/VerifierSnarkjsVy.vy', 'w').write(vk.to_vyper(style='snarkjs'))
" )
    VADDR_B=$(cast send --rpc-url "$RPC" --private-key "$KEY" --create "$($VYPER -f bytecode "$HERE/src/VerifierBytesVy.vy")" --json | jq -r .contractAddress)
    echo "deployed Vyper bytes at $VADDR_B"
    VOK=$(cast call --rpc-url "$RPC" "$VADDR_B" "verifyProof(bytes,uint256[6])(bool)" "$PROOF" "[$INPUTS]")
    VBAD=$(cast call --rpc-url "$RPC" "$VADDR_B" "verifyProof(bytes,uint256[6])(bool)" "$PROOF" "[$BAD]")
    echo "  vyper bytes   genuine -> $VOK, tampered -> $VBAD"
    [ "$VOK" = "true" ] && [ "$VBAD" = "false" ] || { echo "FAIL: vyper bytes-style parity"; exit 1; }

    VADDR_S=$(cast send --rpc-url "$RPC" --private-key "$KEY" --create "$($VYPER -f bytecode "$HERE/src/VerifierSnarkjsVy.vy")" --json | jq -r .contractAddress)
    echo "deployed Vyper snarkjs at $VADDR_S"
    VOK_S=$(cast call --rpc-url "$RPC" "$VADDR_S" "$SIG" "$A" "$B" "$C" "[$INPUTS]")
    VBAD_S=$(cast call --rpc-url "$RPC" "$VADDR_S" "$SIG" "$A" "$B" "$C" "[$BAD]")
    echo "  vyper snarkjs genuine -> $VOK_S, tampered -> $VBAD_S"
    [ "$VOK_S" = "true" ] && [ "$VBAD_S" = "false" ] || { echo "FAIL: vyper snarkjs-style parity"; exit 1; }

    # 6. BLS12-381 (EIP-2537): set up mul.circom over BLS12-381, prove, emit the Vyper verifier,
    #    and check genuine -> true, wrong input -> false, malformed proof -> revert.
    BLS_OUT=$( cd "$ROOT" && uv run python -c "
import groth16py
pk, vk = groth16py.setup_circom('$ROOT/tests/fixtures/mul.circom', curve='bls12-381')
proof = groth16py.prove(pk, {'a': 3, 'b': 4})
assert groth16py.Verifier(vk).verify(proof, [12])
open('$HERE/src/VerifierBls.vy', 'w').write(vk.to_vyper())
bad = bytearray(proof); bad[127] ^= 1
print('0x' + proof.hex(), '0x' + bytes(bad).hex())
" | tail -n 1 )
    read -r BLS_PROOF BLS_BAD <<< "$BLS_OUT"
    VADDR_BLS=$(cast send --rpc-url "$RPC" --private-key "$KEY" --create "$($VYPER -f bytecode "$HERE/src/VerifierBls.vy")" --json | jq -r .contractAddress)
    echo "deployed Vyper BLS12-381 at $VADDR_BLS"
    BSIG="verifyProof(bytes,uint256[1])(bool)"
    BOK=$(cast call --rpc-url "$RPC" "$VADDR_BLS" "$BSIG" "$BLS_PROOF" "[12]")
    BWRONG=$(cast call --rpc-url "$RPC" "$VADDR_BLS" "$BSIG" "$BLS_PROOF" "[13]")
    if cast call --rpc-url "$RPC" "$VADDR_BLS" "$BSIG" "$BLS_BAD" "[12]" >/dev/null 2>&1; then
        BMAL="no-revert"
    else
        BMAL="revert"
    fi
    echo "  vyper bls12-381 genuine -> $BOK, wrong input -> $BWRONG, malformed -> $BMAL"
    [ "$BOK" = "true" ] && [ "$BWRONG" = "false" ] && [ "$BMAL" = "revert" ] || { echo "FAIL: vyper bls12-381 parity"; exit 1; }
else
    echo "  (vyper not installed — skipping Vyper on-chain parity)"
fi

echo "PARITY OK: Solidity + Vyper verifier styles agree with the library"
