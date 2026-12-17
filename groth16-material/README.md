# Groth16 Witness and Proof Material helpers

Types and utilities for producing Groth16 proofs.

Currently we support proof generation using `ark-groth16` and, with the `witness-extension` feature, witness generation using [`circom-witness-rs`](https://docs.rs/circom-witness-rs). A wrapper struct holding all the necessary material is provided, along with helper functions to generate the witness and proof.

BN254 is supported for existing deployments; see the
[security note](https://github.com/TaceoLabs/circom-helpers#security-note-bn254).

## Curves

Both types take the pairing curve as a type parameter:

- `CircomGroth16Prover<P>` (feature `circom-prover`, default) proves from a full witness, such
  as the values of a Circom `.wtns` file parsed with `taceo_circom_types::Witness`. It works
  with any supported curve, including BLS12-381.
- `CircomGroth16Material<P>` (feature `witness-extension`, opt-in) also computes the witness from inputs
  via `circom-witness-rs`. It supports **BN254 only** until `circom-witness-rs` has a release
  with BLS12-381 support: `P` must have BN254's scalar field, so other curves fail to compile.
  For BLS12-381, compute the witness elsewhere (for example Circom's own witness generator)
  and prove with `CircomGroth16Prover`.

To obtain an arkworks `.zkey` for BLS12-381, run
`convert-zkey-to-ark --uncompressed --zkey-path circuit.zkey` (it detects the curve) from
`taceo-circom-types`. Without `--uncompressed`, the output is compressed and must be loaded with
`.compress(Compress::Yes)` on the builder.

With the `reqwest` feature, both builders can download their files from URLs
(`build_from_url` / `build_from_urls`); `reqwest-blocking` adds blocking variants.

In the future, support for producing Groth16 proofs from Noir circuits will be added.
