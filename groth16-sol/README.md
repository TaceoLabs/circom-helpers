# Groth16 Solidity generator

Generate Solidity Groth16 verifiers and proof arguments for BN254 or BLS12-381.
The BN254 verifier uses the existing gnark-based template and supports compressed
and uncompressed proofs. The separate BLS12-381 verifier uses [EIP-2537](https://eips.ethereum.org/EIPS/eip-2537)
and accepts uncompressed proofs only. Its deployment chain must support the
EIP-2537 precompiles (Prague or later).

## Rust API

The `template` feature is enabled by default. Enable `bls12-381` for the BLS
generator and proof encoder:

```toml
taceo-groth16-sol = { version = "0.4.5", features = ["bls12-381"] }
```

```rust,no_run
# #[cfg(not(all(feature = "bls12-381", feature = "template")))]
# fn main() {}
# #[cfg(all(feature = "bls12-381", feature = "template"))]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# fn load_verifying_key() -> ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381> { todo!() }
# fn load_proof() -> ark_groth16::Proof<ark_bls12_381::Bls12_381> { todo!() }
use ark_bls12_381::Bls12_381;
use ark_groth16::{Proof, VerifyingKey};
use taceo_groth16_sol::{
    askama::Template, Bls12_381SolidityVerifierContext,
    SolidityVerifierConfig, prepare_uncompressed_bls12_381_proof,
};

let vk: VerifyingKey<Bls12_381> = load_verifying_key();
let proof: Proof<Bls12_381> = load_proof();
let contract = Bls12_381SolidityVerifierContext::new(
    &vk,
    SolidityVerifierConfig::default(),
)?;
let solidity: String = contract.render()?;
let proof_bytes: [u8; 512] = prepare_uncompressed_bls12_381_proof(&proof);
# Ok(())
# }
```

`Bls12_381SolidityVerifierContext::new` derives the public-input count from
`gamma_abc_g1.len() - 1` and rejects a key without `IC[0]`. The generated
function is `verifyProof(bytes calldata proof, uint256[] calldata input)`.
`input` must contain exactly that many values, in `IC[1]`, `IC[2]`, … order.
Every value must be smaller than the BLS12-381 scalar-field modulus. A valid
proof returns normally; a well-formed invalid proof reverts with
`ProofInvalid()`. A malformed point, missing precompile, or precompile call
without enough gas may revert with `PrecompileCallFailed()`.

The existing BN254 API remains available:

```rust,no_run
# #[cfg(not(feature = "template"))]
# fn main() {}
# #[cfg(feature = "template")]
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let bn254_verifying_key: ark_groth16::VerifyingKey<ark_bn254::Bn254> = todo!();
# let bn254_proof: ark_groth16::Proof<ark_bn254::Bn254> = todo!();
use taceo_groth16_sol::{
    askama::Template, SolidityVerifierConfig, SolidityVerifierContext,
    prepare_compressed_proof, prepare_uncompressed_proof,
};

let contract = SolidityVerifierContext {
    vk: bn254_verifying_key,
    config: SolidityVerifierConfig::default(),
};
let solidity = contract.render()?;
let compressed: [alloy_primitives::U256; 4] = prepare_compressed_proof(&bn254_proof);
let uncompressed: [alloy_primitives::U256; 8] = prepare_uncompressed_proof(&bn254_proof);
# Ok(())
# }
```

## BLS12-381 proof ABI and precompiles

This crate's generated verifier takes a **512-byte** `bytes` proof argument in
the following uncompressed EIP-2537 layout:

| Byte range | Point component | Size |
| --- | --- | ---: |
| 0–127 | A: G1 x, y | 128 |
| 128–383 | B: G2 x.c0, x.c1, y.c0, y.c1 | 256 |
| 384–511 | C: G1 x, y | 128 |

EIP-2537 requires 64-byte Fp components at the **precompile boundary**. A
contract can instead accept eight 48-byte Fp components (384 bytes total) in
calldata and pad them in memory, as [gnark's BLS12-381 verifier](https://github.com/Consensys-Incorporated/gnark/blob/master/backend/groth16/bls12-381/solidity.go)
does. This crate's encoder and CLI use the generated contract's 512-byte ABI.
gnark's raw G2 proof uses c1 then c0; converting that proof for this crate also
requires swapping each Fp2 coefficient pair.

Each Fp component is a 64-byte big-endian integer, padded with 16 leading zero
bytes. The G2 Fp2 order is **c0 then c1**. A point at infinity is all zeroes.
This differs from the BN254 precompile's G2 coefficient order. The verifier
builds the verification-key linear combination with G1 MSM at **0x0c**, using
`(IC[0], 1)` followed by `(IC[i+1], input[i])`. It performs the four-pair
Groth16 check at **0x0f**. Both calls require success and the exact output size
(128 and 32 bytes respectively); the pairing output must equal 1. The verifier
forwards available gas to each precompile, so a future gas repricing cannot
exceed a fixed allowance in the verifier. Under EIP-2537, a malformed
precompile call burns the gas forwarded to it; callers can set a transaction or
call gas limit to bound that cost. A failed call has no reliable EVM signal that
distinguishes malformed input from insufficient gas.
The BN254 template uses modular exponentiation at **0x05**, G1 addition at
**0x06**, G1 multiplication at **0x07**, and pairing at **0x08**.

## CLI

Build with `--features bin`; this enables BLS12-381 support. `--curve` selects
the parser and output format. It defaults to `bn254` for existing commands;
pass `--curve bls12-381` for BLS files.

```sh
cargo build -p taceo-groth16-sol --features bin --bin groth16-sol-utils

groth16-sol-utils extract-verifier --curve bls12-381 \
  --vk verification_key.json --pragma-version '^0.8.13' --output Verifier.sol

groth16-sol-utils generate-call --curve bls12-381 \
  --proof circom.proof --public public.json --output call.txt
```

`extract-verifier` accepts `--pragma-version` and writes Solidity to stdout
unless `--output` is supplied. The default is `^0.8.0` for BN254 and
`^0.8.13` for BLS12-381. The BLS template also enforces Solidity 0.8.13 or
newer if a custom pragma is supplied. Both templates use `memory-safe`
assembly; BN254 users must choose a compiler version of at least 0.8.13.
For both curves, the CLI checks that the Circom JSON `nPublic` equals
`IC.length - 1`.

`generate-call` writes **two textual function arguments**, separated by a
comma; it does not write an ABI-encoded transaction or function selector.
`public.json` is a Circom JSON array of public-input integers as strings.
With `--output`, the file has no trailing newline; stdout adds a newline.

| Curve | Output example | Solidity call |
| --- | --- | --- |
| BLS12-381 | `0x<1024 hex digits>,[33]` | `verifyProof(bytes,uint256[])` |
| BN254, default compressed | `[<4 decimal uint256 values>],[33]` | `verifyCompressedProof(uint256[4],uint256[N])` |
| BN254, `--uncompressed` | `[<8 decimal uint256 values>],[33]` | `verifyProof(uint256[8],uint256[N])` |

The BLS command always emits the uncompressed 512-byte proof and rejects
`--uncompressed`, which only selects the BN254 proof format. BN254 commands and their
default compressed output retain their existing behavior. The BLS proof's
`curve` label must be `bls12381`; BN254 retains its historical behavior of
parsing the points without checking that label.

## Tests

```sh
cargo test -p taceo-groth16-sol --all-features
cd groth16-sol/evm-tests && forge test --evm-version prague
```

The Foundry tests run the generated verifiers for both curves against the real
Circom proofs in `testdata/` (copies of `circom-types/kats/groth16`). Each proof
has public input 33; the fixture extends its key to three inputs with distinct
IC weights, for which `[1, 4, 8]` represents the same linear combination. The
BLS12-381 tests also reject altered or reordered inputs, values outside Fr, an
incorrect input count, malformed proofs, and never report a valid proof as
invalid when too little gas is sent.

The published crate includes `testdata/` for its Rust tests. The repository's
`data/`, `evm-tests/`, and `tests/evm_fixtures.rs` are excluded from the package;
run the Foundry and fixture freshness tests from a source checkout.

The Solidity fixtures in `evm-tests/` are generated by the `evm_fixtures` Rust
test, which fails if they are stale. After changing a template, regenerate them
with:

```sh
UPDATE_EVM_FIXTURES=1 cargo test -p taceo-groth16-sol --all-features --test evm_fixtures
```

## Gas comparison: BN254 and BLS12-381

Both curves were measured with the real Circom KATs, each key extended to three
public inputs `[1, 4, 8]`, using solc 0.8.30, Prague, and 200 optimizer runs.
Calldata gas uses [EIP-2028](https://eips.ethereum.org/EIPS/eip-2028) pricing;
the transaction estimate adds 21,000 base gas.

| Proof argument | ABI calldata | Calldata gas | Verifier gas | Estimated direct transaction gas |
| --- | ---: | ---: | ---: | ---: |
| BN254 uncompressed | 356 bytes | 4,580 | 201,495 | 227,075 |
| BN254 compressed | 228 bytes | 2,532 | 213,527 | 237,059 |
| BLS12-381 | 740 bytes | 7,688 | 211,045 | 239,733 |

| Generated verifier | Runtime code | Deployment gas |
| --- | ---: | ---: |
| BN254 (both proof formats) | 5,006 bytes | 1,135,523 |
| BLS12-381 | 2,992 bytes | 698,608 |

BLS12-381 costs 12,658 gas more per proof than BN254 uncompressed, but
436,915 gas less to deploy, so it is cheaper in aggregate for the first
34 calls. An earlier benchmark of an unpadded 384-byte BLS12-381 proof ABI,
before this gas-handling change, saved about 14 gas per transaction and made
the verifier larger. That format is not offered.

Reproduce with:

```sh
cd groth16-sol/evm-tests
forge test --evm-version prague --optimize --optimizer-runs 200 --gas-report \
  --match-test 'test_real_proof|test_bn_(un)?compressed_proof'
forge build --optimize --optimizer-runs 200 --sizes
```
