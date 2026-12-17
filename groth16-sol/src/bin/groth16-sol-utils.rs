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
    io::Write as _,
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

/// The pairing curve. Read from the `"curve"` label of the input file; `--curve` must match it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Curve {
    /// BN254 (Circom's `bn128`). Only for existing deployments; see the security note.
    Bn254,
    /// BLS12-381 (Circom's `bls12381`). Needs EIP-2537 (Prague or later) on chain.
    Bls12_381,
}

#[derive(Clone, Copy)]
enum Input {
    Proof,
    VerificationKey,
}

const BN254_WARNING: &str = "warning: BN254 should be treated as insecure \
(Ethereum Foundation advisory, 2026-12-06). Use it only for existing deployments \
and prefer BLS12-381 for new ones.";

#[derive(Debug, Args)]
struct GenerateCallConfig {
    /// Expected curve. The curve is read from the proof's `"curve"` label; if given, this must
    /// match it.
    #[clap(long, value_enum)]
    pub curve: Option<Curve>,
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
    /// Emit the 384-byte BLS12-381 proof for `verifyPackedProof` (48-byte Fp values)
    /// instead of the 512-byte one for `verifyProof`.
    #[clap(long)]
    pub packed: bool,
}

#[derive(Debug, Args)]
struct ExtractVerifierConfig {
    /// Expected curve. The curve is read from the verification key's `"curve"` label; if given,
    /// this must match it, or selects the curve of a key without one.
    #[clap(long, value_enum)]
    pub curve: Option<Curve>,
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

fn generate_call(config: &GenerateCallConfig) -> eyre::Result<(Curve, String)> {
    let GenerateCallConfig {
        curve,
        proof,
        public,
        uncompressed,
        packed,
        ..
    } = config;
    let proof_json = std::fs::read(proof).context("while opening proof file")?;
    let curve = detect_curve(&proof_json, proof, *curve, Input::Proof)?;
    let (proof, pub_ins) = match curve {
        Curve::Bn254 => {
            eyre::ensure!(!*packed, "--packed applies only to BLS12-381");
            let proof = parse_proof::<Bn254>(&proof_json)?;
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
            let proof = parse_proof::<Bls12_381>(&proof_json)?;
            let encoded = if *packed {
                taceo_groth16_sol::prepare_packed_bls12_381_proof(&proof).to_vec()
            } else {
                taceo_groth16_sol::prepare_uncompressed_bls12_381_proof(&proof).to_vec()
            };
            (
                format!("0x{}", alloy_primitives::hex::encode(encoded)),
                read_public_inputs::<Bls12_381>(public)?,
            )
        }
    };
    Ok((curve, format!("{proof},[{pub_ins}]")))
}

fn extract_verifier(config: &ExtractVerifierConfig) -> eyre::Result<(Curve, String)> {
    let ExtractVerifierConfig {
        curve,
        vk,
        pragma_version,
        ..
    } = config;
    let vk_json = std::fs::read(vk).context("while opening input file")?;
    let curve = detect_curve(&vk_json, vk, *curve, Input::VerificationKey)?;
    let pragma_version = pragma_version.clone().unwrap_or_else(|| match curve {
        Curve::Bn254 => "^0.8.0".to_owned(),
        Curve::Bls12_381 => "^0.8.13".to_owned(),
    });
    let config = SolidityVerifierConfig { pragma_version };
    let contract = match curve {
        Curve::Bn254 => SolidityVerifierContext {
            vk: parse_vk::<Bn254>(&vk_json)?,
            config,
        }
        .render(),
        Curve::Bls12_381 => {
            Bls12_381SolidityVerifierContext::new(&parse_vk::<Bls12_381>(&vk_json)?, config)?
                .render()
        }
    }
    .context("while rendering contract")?;
    Ok((curve, contract))
}

fn main() -> eyre::Result<ExitCode> {
    let ((curve, contents), output) = match Config::parse().subcommand {
        SubCommand::GenerateCall(config) => (generate_call(&config)?, config.output),
        SubCommand::ExtractVerifier(config) => (extract_verifier(&config)?, config.output),
    };
    if curve == Curve::Bn254 {
        writeln!(std::io::stderr(), "{BN254_WARNING}")?;
    }
    if let Some(output) = output {
        std::fs::write(output, contents).context("while writing output")?;
    } else {
        writeln!(std::io::stdout(), "{contents}")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn detect_curve(
    json: &[u8],
    path: &Path,
    requested: Option<Curve>,
    input: Input,
) -> eyre::Result<Curve> {
    let value: serde_json::Value = serde_json::from_slice(json)
        .with_context(|| format!("while parsing {}", path.display()))?;
    let detected = match value.get("curve").and_then(serde_json::Value::as_str) {
        Some("bn128") => Curve::Bn254,
        Some("bls12381") => Curve::Bls12_381,
        Some(label) => eyre::bail!(
            "unknown curve label {label:?} in {}, expected bn128 or bls12381",
            path.display()
        ),
        None => {
            return match input {
                Input::Proof => eyre::bail!("{} has no \"curve\" label", path.display()),
                Input::VerificationKey => requested.ok_or_else(|| {
                    eyre::eyre!("{} has no \"curve\" label; pass --curve", path.display())
                }),
            };
        }
    };
    if let Some(requested) = requested {
        eyre::ensure!(
            requested == detected,
            "--curve {} does not match {}, which is for {}",
            requested.display_name(),
            path.display(),
            detected.display_name()
        );
    }
    Ok(detected)
}

impl Curve {
    const fn display_name(self) -> &'static str {
        match self {
            Self::Bn254 => "BN254",
            Self::Bls12_381 => "BLS12-381",
        }
    }
}

/// Parse a Circom proof whose curve label was already checked by [`detect_curve`].
fn parse_proof<P: CircomArkworksPairingBridge>(json: &[u8]) -> eyre::Result<ark_groth16::Proof<P>> {
    let proof: Proof<P> = serde_json::from_slice(json).context("while parsing proof")?;
    Ok(proof.into())
}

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

fn parse_vk<P: CircomArkworksPairingBridge>(
    json: &[u8],
) -> eyre::Result<ark_groth16::VerifyingKey<P>> {
    let vk = VerificationKey::<P>::from_reader(json).context("while parsing verification key")?;
    eyre::ensure!(
        vk.n_public.checked_add(1) == Some(vk.ic.len()),
        "verification key nPublic does not match IC length"
    );
    Ok(vk.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unlabeled_keys_can_use_a_curve_override() {
        let detect =
            |json: &[u8], curve, input| detect_curve(json, Path::new("input.json"), curve, input);
        let bn = Some(Curve::Bn254);
        for requested in [None, bn] {
            let missing = detect(b"{}", requested, Input::Proof).unwrap_err();
            assert!(missing.to_string().contains("has no"));
            let unknown = detect(br#"{"curve":"bn254"}"#, requested, Input::Proof).unwrap_err();
            assert!(unknown.to_string().contains("unknown curve label"));
        }
        let missing = detect(b"{}", None, Input::VerificationKey).unwrap_err();
        assert!(missing.to_string().contains("pass --curve"));
        assert_eq!(
            detect(b"{}", bn, Input::VerificationKey).unwrap(),
            Curve::Bn254
        );
    }
}
