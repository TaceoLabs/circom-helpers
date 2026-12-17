pragma circom 2.0.0;

// The circuit behind circom-types/kats/groth16/{bn254,bls12_381}: witness [1, 33, 3, 11].
template Multiplier2() {
    signal input a;
    signal input b;
    signal output c;
    c <== a * b;
}

component main = Multiplier2();
