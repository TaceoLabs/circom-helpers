# Various Crates to work with Circom (and Groth16) proofs from Rust

This repository contains a collection of crates that make working with [Circom ZK circuits](https://docs.circom.io/) and the associated artifacts easier.

## Security note: BN254

On 2026-12-06 the Ethereum Foundation advised that BN254 should be treated as insecure, including
against classical attackers ([coverage](https://www.theregister.com/security/2026/12/07/ethereum-foundation-flags-bn254-as-insecure-and-urges-tornado-cash-withdrawals/5314941)). No attack has been published. Estimates of
BN254's security range from about 100 bits (exTNFS, 2016) down to 60–78 bits; the lower figures
are not peer reviewed. BLS12-381 keeps more margin (about 117–120 bits by earlier estimates), but
is also described as no longer comfortably safe.

BLS12-381 is therefore the **default curve** where a crate picks one:

- `taceo-circom-types` enables `bls12-381` by default; BN254 is opt-in (the `bn254` feature).
- `taceo-groth16-sol` enables `bls12-381` by default, but its BN254 verifier is always
  compiled, since existing deployments depend on it.
- `taceo-ark-serde-compat` enables no curve by default; pick `bls12-381` or `bn254`.
- The CLIs read the curve from their input files rather than defaulting to one, and print a
  warning when the input is for BN254.
- Generic Rust APIs, such as `taceo-groth16` and the prover in `taceo-groth16-material`, take
  the curve as a type parameter.

One exception: witness extension in
`taceo-groth16-material` (`CircomGroth16Material`, feature `witness-extension`) supports BN254
only until `circom-witness-rs` has a release with BLS12-381 support; its curve-generic prover
works with BLS12-381.

- Use BN254 only to verify or migrate existing deployments.
- Prefer BLS12-381 for new deployments. Its on-chain verifier needs EIP-2537 (Prague or later).
- Moving a circuit to BLS12-381 means compiling with `circom --prime bls12381` and replacing
  BN254-specific gadgets, such as BabyJubJub and BN254 Poseidon parameters.

## Crates

Crates are released with a `taceo-` prefix on crates.io, since crate namespaces are not yet supported.

* `ark-serde-compat`: This crate implements a compatibility layer that allows for the serialization of Circom types. When used with human-readable adapters, it uses string de/serialization, with additional checks that the strings are in canonical form.
* `circom-types`: This crate implements Rust types and associated parsing functions for Circom artifacts, including R1CS files, Groth 16 proving keys (ZKeys), Groth16 verification keys, Groth16 proofs, Plonk proving and verification keys, and Plonk proofs as well as support for loading public input files. Supported curves are `BN254` and `BLS-12-381`.
* `groth16`: A minor fork of the arkworks `groth16` [prover](https://docs.rs/ark-groth16/latest/ark_groth16/), which improves the parallelization of some of the internal operations.
* `groth16-material`: A crate with wrapper functionality: a curve-generic Groth16 prover that loads proving keys and proves from a full witness, plus optional witness generation from inputs using [`circom-witness-rs`](https://docs.rs/circom-witness-rs/latest/circom_witness_rs/) graphs (BN254 only for now).
* `groth16-sol`: A crate that takes a Groth16 verification key and outputs a Solidity verifier contract. The BN254 template is based on the audited contract template in [gnark](https://github.com/Consensys/gnark) and produces byte-for-byte identical Solidity code to the gnark one. The BLS12-381 verifier uses a separate, not yet audited template built on the EIP-2537 precompiles.
