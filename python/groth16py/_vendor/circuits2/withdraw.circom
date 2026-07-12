pragma circom 2.0.0;

// Ported to circom 2 from the tornado.cash legacy circom-1 source (see the driving repo).
// Behavioural changes: none. Only: pragma added, the `private` keyword dropped (circom 2 makes
// inputs private by default; public ones are declared on `component main`), and include paths
// resolved via `-l <circomlib>/circuits`. Pedersen/MiMC are unchanged, so a witness built from
// tornadopy's Python crypto (same circomlib hashes) satisfies the constraints.
include "bitify.circom";
include "pedersen.circom";
include "merkleTree.circom";

// computes Pedersen(nullifier + secret)
template CommitmentHasher() {
    signal input nullifier;
    signal input secret;
    signal output commitment;
    signal output nullifierHash;

    component commitmentHasher = Pedersen(496);
    component nullifierHasher = Pedersen(248);
    component nullifierBits = Num2Bits(248);
    component secretBits = Num2Bits(248);
    nullifierBits.in <== nullifier;
    secretBits.in <== secret;
    for (var i = 0; i < 248; i++) {
        nullifierHasher.in[i] <== nullifierBits.out[i];
        commitmentHasher.in[i] <== nullifierBits.out[i];
        commitmentHasher.in[i + 248] <== secretBits.out[i];
    }

    commitment <== commitmentHasher.out[0];
    nullifierHash <== nullifierHasher.out[0];
}

// Verifies that commitment that corresponds to given secret and nullifier is included in the
// merkle tree of deposits
template Withdraw(levels) {
    signal input root;
    signal input nullifierHash;
    signal input recipient; // not taking part in any computations
    signal input relayer;   // not taking part in any computations
    signal input fee;       // not taking part in any computations
    signal input refund;    // not taking part in any computations
    signal input nullifier;
    signal input secret;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    component hasher = CommitmentHasher();
    hasher.nullifier <== nullifier;
    hasher.secret <== secret;
    hasher.nullifierHash === nullifierHash;

    component tree = MerkleTreeChecker(levels);
    tree.leaf <== hasher.commitment;
    tree.root <== root;
    for (var i = 0; i < levels; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }

    // Add hidden signals to make sure that tampering with recipient or fee will invalidate the
    // snark proof. Squares are used to prevent the optimizer from removing those constraints.
    signal recipientSquare;
    signal feeSquare;
    signal relayerSquare;
    signal refundSquare;
    recipientSquare <== recipient * recipient;
    feeSquare <== fee * fee;
    relayerSquare <== relayer * relayer;
    refundSquare <== refund * refund;
}

// Public inputs, in the order the Verifier expects: [root, nullifierHash, recipient, relayer,
// fee, refund] (§5).
component main {public [root, nullifierHash, recipient, relayer, fee, refund]} = Withdraw(20);
