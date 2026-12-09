//! CLI to extract Solidity verifiers and generate proof parameters for Groth16.

use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_ff::Zero as _;
use circom_types::{
    groth16::{Proof, PublicInput, VerificationKey},
    traits::CircomArkworksPairingBridge,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use eyre::Context;
use std::{
    fs::File,
    io::{Read, Write as _},
    path::{Path, PathBuf},
    process::ExitCode,
};
use taceo_groth16_sol::askama::Template;
use taceo_groth16_sol::{
    Bls12_381SolidityVerifierContext, SolidityVerifierConfig, SolidityVerifierContext,
};

/// Utility tools for creating Groth16 Solidity verifiers and proof call arguments.
#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
struct Config {
    #[clap(subcommand)]
    subcommand: SubCommand,
}

#[derive(Debug, Subcommand)]
enum SubCommand {
    GenerateCall(GenerateCallConfig),
    ExtractVerifier(ExtractVerifierConfig),
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum Curve {
    #[default]
    Bn254,
    Bls12_381,
}

#[derive(Debug, Default, Args)]
struct GenerateCallConfig {
    /// Curve of the Circom proof and public inputs.
    #[clap(long, value_enum, default_value_t = Curve::Bn254)]
    pub curve: Curve,
    /// Path to Circom proof.
    #[clap(long)]
    pub proof: PathBuf,
    /// Path to Circom public inputs.
    #[clap(long)]
    pub public: PathBuf,
    /// Location of the output file. Write to stdout if omitted.
    #[clap(short, long)]
    pub output: Option<PathBuf>,
    /// Emit BN254 points without compression. BLS12-381 is always uncompressed.
    #[clap(long)]
    pub uncompressed: bool,
}

#[derive(Debug, Default, Args)]
struct ExtractVerifierConfig {
    /// Curve of the Circom verification key.
    #[clap(long, value_enum, default_value_t = Curve::Bn254)]
    pub curve: Curve,
    /// Path to Circom verification key.
    #[clap(short, long)]
    pub vk: PathBuf,
    /// Output of the Solidity file. Write to stdout if omitted.
    #[clap(short, long)]
    pub output: Option<PathBuf>,
    /// Solidity version requirement (default: ^0.8.0 for BN254, ^0.8.13 for BLS12-381).
    #[clap(long)]
    pub pragma_version: Option<String>,
}

/// Build the `verifyProof` call arguments: the proof followed by the public inputs.
fn generate_call(config: &GenerateCallConfig) -> eyre::Result<String> {
    let GenerateCallConfig {
        curve,
        proof,
        public,
        uncompressed,
        ..
    } = config;
    let (proof, pub_ins) = match curve {
        Curve::Bn254 => {
            let proof = read_proof::<Bn254>(proof, false)?;
            let words = if *uncompressed {
                taceo_groth16_sol::prepare_uncompressed_proof(&proof).to_vec()
            } else {
                taceo_groth16_sol::prepare_compressed_proof(&proof).to_vec()
            };
            let words = words.iter().map(ToString::to_string).collect::<Vec<_>>();
            (
                format!("[{}]", words.join(",")),
                read_public_inputs::<Bn254>(public)?,
            )
        }
        Curve::Bls12_381 => {
            eyre::ensure!(
                !*uncompressed,
                "--uncompressed applies only to BN254; BLS12-381 proofs are always uncompressed"
            );
            let proof = read_proof::<Bls12_381>(proof, true)?;
            let encoded = taceo_groth16_sol::prepare_uncompressed_bls12_381_proof(&proof);
            (
                format!("0x{}", alloy_primitives::hex::encode(encoded)),
                read_public_inputs::<Bls12_381>(public)?,
            )
        }
    };
    Ok(format!("{proof},[{pub_ins}]"))
}

/// Parse a Circom proof. BN254 keeps its historical behavior of accepting any
/// curve label; the new BLS12-381 path checks its label.
fn parse_proof<P: CircomArkworksPairingBridge>(
    reader: impl Read,
    check_curve: bool,
) -> eyre::Result<ark_groth16::Proof<P>> {
    let proof: Proof<P> = serde_json::from_reader(reader)?;
    if check_curve {
        let expected = P::get_circom_name();
        eyre::ensure!(proof.curve == expected, "proof curve is not {expected}");
    }
    Ok(proof.into())
}

fn read_proof<P: CircomArkworksPairingBridge>(
    path: &Path,
    check_curve: bool,
) -> eyre::Result<ark_groth16::Proof<P>> {
    parse_proof(File::open(path)?, check_curve)
}

/// Read Circom public inputs and format them as a comma-separated list.
fn read_public_inputs<P: CircomArkworksPairingBridge>(path: &Path) -> eyre::Result<String> {
    let inputs: PublicInput<P::ScalarField> = serde_json::from_reader(File::open(path)?)?;
    Ok(inputs
        .0
        .into_iter()
        .map(|x| {
            if x.is_zero() {
                "0".to_owned()
            } else {
                x.to_string()
            }
        })
        .collect::<Vec<String>>()
        .join(","))
}

/// Read a Circom verification key and check that `nPublic` matches its IC points.
fn read_vk<P: CircomArkworksPairingBridge>(
    path: &Path,
) -> eyre::Result<ark_groth16::VerifyingKey<P>> {
    let vk =
        VerificationKey::<P>::from_reader(File::open(path).context("while opening input file")?)
            .context("while parsing verification key")?;
    eyre::ensure!(
        vk.n_public.checked_add(1) == Some(vk.ic.len()),
        "verification key nPublic does not match IC length"
    );
    Ok(vk.into())
}

/// Render the Solidity verifier for a Circom verification key.
fn extract_verifier(config: &ExtractVerifierConfig) -> eyre::Result<String> {
    let ExtractVerifierConfig {
        curve,
        vk,
        pragma_version,
        ..
    } = config;
    let pragma_version = pragma_version.clone().unwrap_or_else(|| match curve {
        Curve::Bn254 => "^0.8.0".to_owned(),
        Curve::Bls12_381 => "^0.8.13".to_owned(),
    });
    let config = SolidityVerifierConfig { pragma_version };
    match curve {
        Curve::Bn254 => SolidityVerifierContext {
            vk: read_vk::<Bn254>(vk)?,
            config,
        }
        .render(),
        Curve::Bls12_381 => {
            Bls12_381SolidityVerifierContext::new(&read_vk::<Bls12_381>(vk)?, config)?.render()
        }
    }
    .context("while rendering contract")
}

/// Run a subcommand and return its output text.
fn run(subcommand: &SubCommand) -> eyre::Result<String> {
    match subcommand {
        SubCommand::GenerateCall(config) => generate_call(config),
        SubCommand::ExtractVerifier(config) => extract_verifier(config),
    }
}

fn main() -> eyre::Result<ExitCode> {
    let config = Config::parse();
    let contents = run(&config.subcommand)?;
    let output = match &config.subcommand {
        SubCommand::GenerateCall(config) => &config.output,
        SubCommand::ExtractVerifier(config) => &config.output,
    };
    if let Some(output) = output {
        std::fs::write(output, contents).context("while writing output")?;
    } else {
        writeln!(std::io::stdout(), "{contents}")?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse `args` as a command line and return the subcommand's output text.
    fn cli(args: &[&str]) -> eyre::Result<String> {
        let config = Config::try_parse_from(
            std::iter::once("groth16-sol-utils").chain(args.iter().copied()),
        )?;
        run(&config.subcommand)
    }

    /// Path of a test fixture under `testdata/`.
    fn testdata(file: &str) -> String {
        format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR"))
    }

    #[test]
    fn bls12_381_commands() {
        let vk = testdata("bls12_381/verification_key.json");
        let verifier = cli(&["extract-verifier", "--curve", "bls12-381", "--vk", &vk]).unwrap();
        assert!(verifier.contains("pragma solidity ^0.8.13;"));
        assert!(verifier.contains("pragma solidity >=0.8.13;"));
        assert!(verifier.contains("NUM_PUBLIC_INPUTS = 1"));
        assert!(verifier.contains("address(0x0c).staticcall(msmInput)"));
        assert!(verifier.contains("address(0x0f).staticcall(pairs)"));

        let (proof, public) = (testdata("bls12_381/circom.proof"), testdata("public.json"));
        let call = cli(&[
            "generate-call",
            "--curve",
            "bls12-381",
            "--proof",
            &proof,
            "--public",
            &public,
        ])
        .unwrap();
        let (proof, public) = call.split_once(',').unwrap();
        assert!(proof.starts_with("0x"));
        assert_eq!(proof.len(), 2 + 512 * 2);
        assert_eq!(public, "[33]");
    }

    #[test]
    fn bn254_is_the_default_curve() {
        let vk = testdata("bn254/verification_key.json");
        let verifier = cli(&["extract-verifier", "--vk", &vk]).unwrap();
        assert!(verifier.contains("pragma solidity ^0.8.0;"));
        assert!(verifier.contains("PRECOMPILE_VERIFY = 0x08"));

        let (proof, public) = (testdata("bn254/circom.proof"), testdata("public.json"));
        let call = cli(&["generate-call", "--proof", &proof, "--public", &public]).unwrap();
        assert!(call.starts_with('['));
        assert!(call.ends_with(",[33]"));
    }

    #[test]
    fn bls12_381_rejects_uncompressed_flag() {
        let (proof, public) = (testdata("bls12_381/circom.proof"), testdata("public.json"));
        let err = cli(&[
            "generate-call",
            "--curve",
            "bls12-381",
            "--uncompressed",
            "--proof",
            &proof,
            "--public",
            &public,
        ])
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--uncompressed applies only to BN254")
        );
    }

    #[test]
    fn bn254_keeps_accepting_alternate_curve_labels() {
        let mut proof: serde_json::Value =
            serde_json::from_slice(&std::fs::read(testdata("bn254/circom.proof")).unwrap())
                .unwrap();
        proof["curve"] = "bn254".into();
        let proof = serde_json::to_vec(&proof).unwrap();
        parse_proof::<Bn254>(proof.as_slice(), false).unwrap();
    }

    #[test]
    fn bls12_381_rejects_wrong_curve_label() {
        let mut proof: serde_json::Value =
            serde_json::from_slice(&std::fs::read(testdata("bls12_381/circom.proof")).unwrap())
                .unwrap();
        proof["curve"] = "bn128".into();
        let proof = serde_json::to_vec(&proof).unwrap();
        let error = parse_proof::<Bls12_381>(proof.as_slice(), true).unwrap_err();
        assert!(error.to_string().contains("proof curve is not bls12381"));
    }
}
