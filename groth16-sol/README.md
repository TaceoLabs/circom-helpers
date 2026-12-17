# Groth16 Solidity generator

Generate Solidity Groth16 verifiers and proof arguments for BN254 or BLS12-381.
The BN254 verifier uses the existing gnark-based template and supports compressed
and uncompressed proofs. The separate BLS12-381 verifier uses the
[EIP-2537](https://eips.ethereum.org/EIPS/eip-2537) precompiles, so its chain must support
them (Prague or later). It accepts uncompressed proofs only, either EIP-2537-padded
(512 bytes) or packed (384 bytes).

BN254 is supported for existing deployments; see the
[security note](https://github.com/TaceoLabs/circom-helpers#security-note-bn254).

## Rust API

Both verifier generators require `template`. BLS12-381 support also requires
`bls12-381`. Both features are enabled by default. The BN254 proof encoder is
always available.

```toml
taceo-groth16-sol = "0.5"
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
    SolidityVerifierConfig, prepare_packed_bls12_381_proof,
    prepare_uncompressed_bls12_381_proof,
};

let vk: VerifyingKey<Bls12_381> = load_verifying_key();
let proof: Proof<Bls12_381> = load_proof();
let contract = Bls12_381SolidityVerifierContext::new(
    &vk,
    SolidityVerifierConfig::default(),
)?;
let solidity: String = contract.render()?;
let proof_bytes: [u8; 512] = prepare_uncompressed_bls12_381_proof(&proof);
// Or, for `verifyPackedProof`:
let packed_bytes: [u8; 384] = prepare_packed_bls12_381_proof(&proof);
# Ok(())
# }
```

For BN254, render a `SolidityVerifierContext { vk, config }` and encode proofs with
`prepare_compressed_proof` or `prepare_uncompressed_proof`.

## BLS12-381 verifier ABI

The generated contract has two functions that differ only in the proof layout:
`verifyProof(bytes calldata proof, uint256[N] calldata input)` and
`verifyPackedProof(bytes calldata proof, uint256[N] calldata input)`, where `N` is the
circuit's public-input count (`gamma_abc_g1.len() - 1`) and must be at least one. `input`
values are in `IC[1]`, `IC[2]`, … order, each smaller than the BLS12-381 scalar-field
modulus. Encode exactly `N` inputs: Solidity ignores extra calldata, and reverts without a
custom error if the argument head is too short. A valid proof returns normally; a well-formed
invalid proof, or a proof of the wrong byte length, reverts with `ProofInvalid()`. A malformed point,
missing precompile, or precompile call without enough gas may revert with
`PrecompileCallFailed()`.

`verifyProof` takes a **512-byte** proof in the EIP-2537 layout: each Fp value is 64
big-endian bytes with 16 leading zero bytes, G2 coefficients are ordered **c0 then
c1**, and a point at infinity is all zeroes.

| Byte range | Point component | Size |
| --- | --- | ---: |
| 0–127 | A: G1 x, y | 128 |
| 128–383 | B: G2 x.c0, x.c1, y.c0, y.c1 | 256 |
| 384–511 | C: G1 x, y | 128 |

`verifyPackedProof` takes a **384-byte** proof with the same eight Fp values in the
same order, each as 48 bytes without the padding. It sends 17% fewer bytes, but on
Ethereum L1 it costs about 200 gas more per call, since zero bytes are cheap calldata
and the verifier pads them back in memory. Use it where every calldata byte costs the
same.

gnark's raw G2 proof uses c1 then c0; converting such a proof also requires swapping
each Fp2 coefficient pair.

On a three-input key, verifying costs about 210,000 gas on BLS12-381 against 201,000 for
BN254 (uncompressed), and the BLS12-381 verifier is about 460,000 gas cheaper to deploy.

## CLI

Build with `--features bin`. Each command reads the curve from the `"curve"` label of its
snarkjs input file. An explicit `--curve` must match any label present. With `extract-verifier`,
it also selects the curve for an unlabeled verification key, such as one written by
`taceo-circom-types`. BN254 inputs print a security warning.

```sh
cargo build -p taceo-groth16-sol --features bin --bin groth16-sol-utils

groth16-sol-utils extract-verifier \
  --vk verification_key.json --pragma-version '^0.8.13' --output Verifier.sol

groth16-sol-utils generate-call \
  --proof circom.proof --public public.json --output call.txt
```

`generate-call` writes the two function arguments as text, separated by a comma:

| Curve | Output example | Solidity call |
| --- | --- | --- |
| BLS12-381 | `0x<1024 hex digits>,[33]` | `verifyProof(bytes,uint256[N])` |
| BLS12-381, `--packed` | `0x<768 hex digits>,[33]` | `verifyPackedProof(bytes,uint256[N])` |
| BN254, default compressed | `[<4 decimal uint256 values>],[33]` | `verifyCompressedProof(uint256[4],uint256[N])` |
| BN254, `--uncompressed` | `[<8 decimal uint256 values>],[33]` | `verifyProof(uint256[8],uint256[N])` |

## Tests

```sh
cargo test -p taceo-groth16-sol --all-features
cd groth16-sol/evm-tests && forge test --evm-version prague
```

The Solidity fixtures in `evm-tests/` are generated by the `evm_fixtures` test, which
fails if they are stale. Regenerate them with
`UPDATE_EVM_FIXTURES=1 cargo test -p taceo-groth16-sol --all-features --test evm_fixtures`.
