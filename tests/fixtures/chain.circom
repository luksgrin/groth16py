pragma circom 2.0.0;
// A larger interop circuit (~2.1k constraints): a chain of quadratic steps mixing a public
// input, plus a circomlib range check (multi-term linear combinations). Field-generic, so it
// compiles for both BN254 and BLS12-381. Public signals: [out, y].
include "bitify.circom";

template Chain(n) {
    signal input x;
    signal input y;
    signal output out;
    signal s[n];
    s[0] <== x * y;
    for (var i = 1; i < n; i++) {
        s[i] <== s[i - 1] * (s[i - 1] + y) + i;
    }
    component bits = Num2Bits(64);
    bits.in <== x;
    out <== s[n - 1] + bits.out[0];
}

component main {public [y]} = Chain(2048);
