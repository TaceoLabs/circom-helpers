//! Keeps the Foundry fixtures in `evm-tests/` in sync with the templates and KAT proofs.
//!
//! With the `bin` feature, the same vectors also check CLI output against the Rust API.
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

#[cfg(feature = "bin")]
mod cli {
    use super::*;
    use std::process::Command;

    #[test]
    fn curve_selection() -> Result<()> {
        for (dir, curve, other, invalid) in [
            ("bn254", "bn254", "bls12-381", "--packed"),
            ("bls12_381", "bls12-381", "bn254", "--uncompressed"),
        ] {
            for command in ["extract-verifier", "generate-call"] {
                assert_eq!(
                    run(dir, command, &[])?,
                    run(dir, command, &["--curve", curve])?
                );
                let err = run(dir, command, &["--curve", other]).unwrap_err();
                assert!(err.to_string().contains("does not match"), "{err}");
            }
            let err = run(dir, "generate-call", &[invalid]).unwrap_err();
            assert!(
                err.to_string().contains(&format!("{invalid} applies only")),
                "{err}"
            );
        }
        Ok(())
    }

    #[test]
    fn bls12_381_outputs() -> Result<()> {
        let dir = "bls12_381";
        let (vk, proof) = kat::<Bls12_381>(dir)?;
        let config = SolidityVerifierConfig {
            pragma_version: String::from("^0.8.13"),
        };
        let verifier = Bls12_381SolidityVerifierContext::new(&vk, config)?.render()?;
        assert_eq!(run(dir, "extract-verifier", &[])?, verifier.trim_end());
        let padded = alloy_primitives::hex::encode(prepare_uncompressed_bls12_381_proof(&proof));
        let packed = alloy_primitives::hex::encode(prepare_packed_bls12_381_proof(&proof));
        let call = |flags: &[&str]| run(dir, "generate-call", flags);
        assert_eq!(call(&[])?, format!("0x{padded},[33]"));
        assert_eq!(call(&["--packed"])?, format!("0x{packed},[33]"));
        Ok(())
    }

    #[test]
    fn bn254_outputs() -> Result<()> {
        let dir = "bn254";
        let (vk, proof) = kat::<Bn254>(dir)?;
        let verifier = SolidityVerifierContext {
            vk,
            config: SolidityVerifierConfig::default(),
        }
        .render()?;
        assert_eq!(run(dir, "extract-verifier", &[])?, verifier.trim_end());
        let compressed = prepare_compressed_proof(&proof);
        let full = prepare_uncompressed_proof(&proof);
        for (flags, words) in [(&[][..], &compressed[..]), (&["--uncompressed"], &full[..])] {
            let call = run(dir, "generate-call", flags)?;
            let encoded = words
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(call, format!("[{encoded}],[33]"));
        }
        Ok(())
    }

    /// A key without a `"curve"` label, as written by `taceo-circom-types`, needs `--curve`.
    #[test]
    fn unlabeled_verification_key() -> Result<()> {
        let dir = "bls12_381";
        let mut vk: serde_json::Value =
            serde_json::from_slice(&fs::read(kat_dir(dir).join("verification_key.json"))?)?;
        vk.as_object_mut()
            .ok_or("verification key is not a JSON object")?
            .remove("curve")
            .ok_or("KAT verification key has no curve label")?;
        let path = std::env::temp_dir().join(format!(
            "groth16-sol-unlabeled-vk-{}.json",
            std::process::id()
        ));
        fs::write(&path, serde_json::to_vec(&vk)?)?;
        let extract = |flags: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_groth16-sol-utils"))
                .arg("extract-verifier")
                .args(flags)
                .arg("--vk")
                .arg(&path)
                .output()
        };
        let (without, with) = (extract(&[]), extract(&["--curve", "bls12-381"]));
        fs::remove_file(&path)?;

        let without = without?;
        assert!(!without.status.success());
        let stderr = String::from_utf8(without.stderr)?;
        assert!(stderr.contains("pass --curve"), "{stderr}");

        let with = with?;
        assert!(
            with.status.success(),
            "{}",
            String::from_utf8_lossy(&with.stderr)
        );
        assert_eq!(
            String::from_utf8(with.stdout)?.trim_end(),
            run(dir, "extract-verifier", &[])?
        );
        Ok(())
    }

    fn run(curve: &str, command: &str, flags: &[&str]) -> Result<String> {
        let dir = kat_dir(curve);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_groth16-sol-utils"));
        cmd.arg(command).args(flags);
        if command == "extract-verifier" {
            cmd.arg("--vk").arg(dir.join("verification_key.json"));
        } else {
            cmd.arg("--proof")
                .arg(dir.join("circom.proof"))
                .args(["--public", "testdata/public.json"]);
        }
        let output = cmd.output()?;
        let stderr = String::from_utf8(output.stderr)?;
        if !output.status.success() {
            return Err(Box::from(stderr));
        }
        assert_eq!(
            stderr.contains("warning: BN254"),
            curve == "bn254",
            "{stderr}"
        );
        Ok(String::from_utf8(output.stdout)?.trim_end().to_owned())
    }
}

/// Load the KAT for `curve` and extend its key from one to three public inputs.
///
/// The real proof has public input 33. Adding IC points 2·IC[1] and 3·IC[1] makes the
/// inputs `[1, 4, 8]` equivalent to 33, with distinct weights so the Foundry tests can
/// detect reordered inputs.
fn three_input_kat<P: CircomArkworksPairingBridge>(
    curve: &str,
) -> Result<(ark_groth16::VerifyingKey<P>, ark_groth16::Proof<P>)> {
    let (mut vk, proof) = kat::<P>(curve)?;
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

fn kat<P: CircomArkworksPairingBridge>(
    curve: &str,
) -> Result<(ark_groth16::VerifyingKey<P>, ark_groth16::Proof<P>)> {
    let dir = kat_dir(curve);
    let vk = VerificationKey::<P>::from_reader(fs::File::open(dir.join("verification_key.json"))?)?;
    let proof: Proof<P> = serde_json::from_slice(&fs::read(dir.join("circom.proof"))?)?;
    Ok((
        ark_groth16::VerifyingKey::from(vk),
        ark_groth16::Proof::from(proof),
    ))
}

fn kat_dir(curve: &str) -> PathBuf {
    root().join("../circom-types/kats/groth16").join(curve)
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

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
