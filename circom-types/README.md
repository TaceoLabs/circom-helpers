# Circom Rust Interoperability: Types

Types and utilities for reading Circom-generated files into arkworks representations.

BLS12-381 is the default curve. BN254 (feature `bn254`) is supported for existing deployments;
see the [security note](https://github.com/TaceoLabs/circom-helpers#security-note-bn254).

This crate provides deserialization support for Circom's binary and JSON formats, including proofs, verification keys, witnesses, R1CS constraint systems, and zkeys for both Groth16 and PLONK proof systems.

## `convert-zkey-to-ark`

With the `bin` feature, `convert-zkey-to-ark --zkey-path circuit.zkey` converts a Circom
Groth16 `.zkey` into the arkworks format (`arks.zkey`, compressed unless `--uncompressed`). It
detects the curve from the zkey: BN254 or BLS12-381; a zkey for any other curve is an error.
`--curve bn254|bls12-381` (env `CURVE`) is optional and only confirms the detected curve: if it
disagrees, the command fails. BN254 zkeys print a security warning.
