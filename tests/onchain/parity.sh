#!/usr/bin/env bash
# On-chain parity check (§11.4): emit the bytes-style verifier via groth16py's OWN Python
# API, deploy it to anvil, and confirm the deployed verifyProof agrees with the library —
# genuine proof -> true, tampered input -> false. This exercises the Fp2 swap and pairing
# ordering against the real EVM alt_bn128 precompiles.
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

# 2. Start a throwaway anvil.
anvil --silent &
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

echo "PARITY OK: both deployed verifier styles agree with the library (§11.4)"
