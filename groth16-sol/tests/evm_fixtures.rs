//! Keeps the Foundry fixtures in `evm-tests/` in sync with the templates and KAT proofs.
//!
//! The Foundry tests run the generated verifiers against real Circom proofs. This test
//! fails if a committed fixture differs from what the current code renders. Regenerate with:
//!
//! ```sh
//! UPDATE_EVM_FIXTURES=1 cargo test -p taceo-groth16-sol --all-features --test evm_fixtures
//! ```
#![cfg(all(feature = "bls12-381", feature = "template"))]

use alloy_primitives::U256;
use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_ec::{CurveGroup, pairing::Pairing};
use askama::Template;
use circom_types::{
    groth16::{Proof, VerificationKey},
    traits::CircomArkworksPairingBridge,
};
use std::{fs, path::PathBuf};
use taceo_groth16_sol::{
    Bls12_381SolidityVerifierContext, SolidityVerifierConfig, SolidityVerifierContext,
    prepare_compressed_proof, prepare_packed_bls12_381_proof, prepare_uncompressed_bls12_381_proof,
    prepare_uncompressed_proof,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Load the KAT for `curve` and extend its key from one to three public inputs.
///
/// The real proof has public input 33. Adding IC points 2·IC[1] and 3·IC[1] makes the
/// inputs `[1, 4, 8]` equivalent to 33, with distinct weights so the Foundry tests can
/// detect reordered inputs.
fn three_input_kat<P: CircomArkworksPairingBridge>(
    curve: &str,
) -> Result<(ark_groth16::VerifyingKey<P>, ark_groth16::Proof<P>)> {
    let kat = root().join("testdata").join(curve);
    let mut vk: ark_groth16::VerifyingKey<P> =
        VerificationKey::<P>::from_reader(fs::File::open(kat.join("verification_key.json"))?)?
            .into();
    let proof: Proof<P> = serde_json::from_slice(&fs::read(kat.join("circom.proof"))?)?;
    let proof: ark_groth16::Proof<P> = proof.into();

    let base = vk.gamma_abc_g1[1];
    vk.gamma_abc_g1
        .push((base * P::ScalarField::from(2u64)).into_affine());
    vk.gamma_abc_g1
        .push((base * P::ScalarField::from(3u64)).into_affine());
    let inputs = [1u64, 4, 8].map(<P as Pairing>::ScalarField::from);
    assert!(
        ark_groth16::Groth16::<P>::verify_proof(
            &ark_groth16::prepare_verifying_key(&vk),
            &proof,
            &inputs,
        )?,
        "the {curve} proof must satisfy the derived three-input key"
    );
    Ok((vk, proof))
}

fn fixture_library(name: &str, functions: &[(&str, &str, String)]) -> String {
    let body = functions
        .iter()
        .map(|(function, ty, value)| {
            format!(
                "    function {function}() internal pure returns ({ty} memory) {{\n        return {value};\n    }}\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\n\nlibrary {name} {{\n{body}}}\n"
    )
}

// One element per line, as `forge fmt` writes it.
fn solidity_array(values: &[U256]) -> String {
    let elements = values
        .iter()
        .enumerate()
        .map(|(i, value)| {
            if i == 0 {
                format!("            uint256({value})")
            } else {
                format!("            {value}")
            }
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!("[\n{elements}\n        ]")
}

fn check_or_update(path: &str, contents: &str) -> Result<()> {
    let path = root().join("evm-tests").join(path);
    if std::env::var_os("UPDATE_EVM_FIXTURES").is_some() {
        fs::write(&path, contents)?;
    } else {
        assert!(
            fs::read_to_string(&path)? == contents,
            "{} is stale; regenerate with UPDATE_EVM_FIXTURES=1 cargo test -p taceo-groth16-sol --all-features --test evm_fixtures",
            path.display()
        );
    }
    Ok(())
}

#[test]
fn bls12_381_fixture_is_current() -> Result<()> {
    let (vk, proof) = three_input_kat::<Bls12_381>("bls12_381")?;
    let verifier =
        Bls12_381SolidityVerifierContext::new(&vk, SolidityVerifierConfig::default())?.render()?;
    let packed = alloy_primitives::hex::encode(prepare_packed_bls12_381_proof(&proof));
    let proof = alloy_primitives::hex::encode(prepare_uncompressed_bls12_381_proof(&proof));

    check_or_update("src/Verifier.sol", &verifier)?;
    check_or_update(
        "test/BlsFixture.sol",
        &fixture_library(
            "BlsFixture",
            &[
                ("proof", "bytes", format!("hex\"{proof}\"")),
                ("packedProof", "bytes", format!("hex\"{packed}\"")),
            ],
        ),
    )
}

#[test]
fn bn254_fixture_is_current() -> Result<()> {
    let (vk, proof) = three_input_kat::<Bn254>("bn254")?;
    let verifier = SolidityVerifierContext {
        vk,
        config: SolidityVerifierConfig::default(),
    }
    .render()?
    .replacen("contract Verifier {", "contract BnVerifier {", 1);

    check_or_update("src/BnVerifier.sol", &format!("{verifier}\n"))?;
    check_or_update(
        "test/BnFixture.sol",
        &fixture_library(
            "BnFixture",
            &[
                (
                    "proof",
                    "uint256[8]",
                    solidity_array(&prepare_uncompressed_proof(&proof)),
                ),
                (
                    "compressedProof",
                    "uint256[4]",
                    solidity_array(&prepare_compressed_proof(&proof)),
                ),
            ],
        ),
    )
}
