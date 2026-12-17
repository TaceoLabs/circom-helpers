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

impl Curve {
    /// The `"curve"` label snarkjs writes into proofs and verification keys.
    const fn circom_label(self) -> &'static str {
        match self {
            Self::Bn254 => "bn128",
            Self::Bls12_381 => "bls12381",
        }
    }

    const fn display_name(self) -> &'static str {
        match self {
            Self::Bn254 => "BN254",
            Self::Bls12_381 => "BLS12-381",
        }
    }

    /// The curve named by a snarkjs `"curve"` label.
    fn from_circom_label(label: &str) -> eyre::Result<Self> {
        [Self::Bn254, Self::Bls12_381]
            .into_iter()
            .find(|curve| curve.circom_label() == label)
            .ok_or_else(|| {
                eyre::eyre!("unknown curve label {label:?}; expected \"bn128\" or \"bls12381\"")
            })
    }
}

/// Reads the curve from the `"curve"` label of a snarkjs JSON file, or `None` if it has none. An
/// unknown label, or one that does not match `requested`, is an error.
fn detect_curve(json: &[u8], path: &Path, requested: Option<Curve>) -> eyre::Result<Option<Curve>> {
    let value: serde_json::Value = serde_json::from_slice(json)
        .with_context(|| format!("while parsing {}", path.display()))?;
    let Some(label) = value.get("curve").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    let detected = Curve::from_circom_label(label)
        .with_context(|| format!("while reading the curve of {}", path.display()))?;
    if let Some(requested) = requested {
        eyre::ensure!(
            requested == detected,
            "--curve {} does not match {}, which is for {}",
            requested.display_name(),
            path.display(),
            detected.display_name()
        );
    }
    Ok(Some(detected))
}

/// Printed to stderr whenever a command runs on BN254.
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

/// Build the `verifyProof` call arguments: the proof followed by the public inputs.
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
    let curve = detect_curve(&proof_json, proof, *curve)?
        .ok_or_else(|| eyre::eyre!("{} has no \"curve\" label", proof.display()))?;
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

/// Parse a Circom proof whose curve label was already checked by [`detect_curve`].
fn parse_proof<P: CircomArkworksPairingBridge>(json: &[u8]) -> eyre::Result<ark_groth16::Proof<P>> {
    let proof: Proof<P> = serde_json::from_slice(json).context("while parsing proof")?;
    Ok(proof.into())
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

/// Parse a Circom verification key and check that `nPublic` matches its IC points.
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

/// Render the Solidity verifier for a Circom verification key.
fn extract_verifier(config: &ExtractVerifierConfig) -> eyre::Result<(Curve, String)> {
    let ExtractVerifierConfig {
        curve,
        vk,
        pragma_version,
        ..
    } = config;
    let vk_json = std::fs::read(vk).context("while opening input file")?;
    let curve = detect_curve(&vk_json, vk, *curve)?
        .or(*curve)
        .ok_or_else(|| eyre::eyre!("{} has no \"curve\" label; pass --curve", vk.display()))?;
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

/// Run a subcommand and return the curve it used and its output text.
fn run(subcommand: &SubCommand) -> eyre::Result<(Curve, String)> {
    match subcommand {
        SubCommand::GenerateCall(config) => generate_call(config),
        SubCommand::ExtractVerifier(config) => extract_verifier(config),
    }
}

fn main() -> eyre::Result<ExitCode> {
    let config = Config::parse();
    let (curve, contents) = run(&config.subcommand)?;
    if curve == Curve::Bn254 {
        writeln!(std::io::stderr(), "{BN254_WARNING}")?;
    }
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
        Ok(cli_with_curve(args)?.1)
    }

    /// Like [`cli`], but also returns the curve the command used.
    fn cli_with_curve(args: &[&str]) -> eyre::Result<(Curve, String)> {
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
        assert!(verifier.contains("staticcall(gas(), 0x0c, add(msmInput, 0x20)"));
        assert!(verifier.contains("staticcall(gas(), 0x0f, p, 1536, 0x00, 0x20)"));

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
        assert!(verifier.contains("function verifyPackedProof(bytes calldata proof"));

        let packed_call = cli(&[
            "generate-call",
            "--curve",
            "bls12-381",
            "--packed",
            "--proof",
            &testdata("bls12_381/circom.proof"),
            "--public",
            &testdata("public.json"),
        ])
        .unwrap();
        let (packed, packed_public) = packed_call.split_once(',').unwrap();
        assert_eq!(packed.len(), 2 + 384 * 2);
        assert_eq!(packed_public, "[33]");
    }

    #[test]
    fn bn254_rejects_packed_flag() {
        let (proof, public) = (testdata("bn254/circom.proof"), testdata("public.json"));
        let err = cli(&[
            "generate-call",
            "--curve",
            "bn254",
            "--packed",
            "--proof",
            &proof,
            "--public",
            &public,
        ])
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("--packed applies only to BLS12-381")
        );
    }

    #[test]
    fn bn254_commands() {
        let vk = testdata("bn254/verification_key.json");
        let verifier = cli(&["extract-verifier", "--curve", "bn254", "--vk", &vk]).unwrap();
        assert!(verifier.contains("pragma solidity ^0.8.0;"));
        assert!(verifier.contains("PRECOMPILE_VERIFY = 0x08"));

        let (proof, public) = (testdata("bn254/circom.proof"), testdata("public.json"));
        let call = cli(&[
            "generate-call",
            "--curve",
            "bn254",
            "--proof",
            &proof,
            "--public",
            &public,
        ])
        .unwrap();
        assert!(call.starts_with('['));
        assert!(call.ends_with(",[33]"));
    }

    #[test]
    fn curve_is_detected_from_the_input() {
        let public = testdata("public.json");
        for (dir, curve) in [("bn254", Curve::Bn254), ("bls12_381", Curve::Bls12_381)] {
            let vk = testdata(&format!("{dir}/verification_key.json"));
            let (detected, _) = cli_with_curve(&["extract-verifier", "--vk", &vk]).unwrap();
            assert_eq!(detected, curve, "verification key in {dir}");

            let proof = testdata(&format!("{dir}/circom.proof"));
            let (detected, call) =
                cli_with_curve(&["generate-call", "--proof", &proof, "--public", &public]).unwrap();
            assert_eq!(detected, curve, "proof in {dir}");
            assert!(call.ends_with(",[33]"));
        }
    }

    #[test]
    fn curve_flag_must_match_the_input() {
        let vk = testdata("bls12_381/verification_key.json");
        let err = cli(&["extract-verifier", "--curve", "bn254", "--vk", &vk]).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("--curve BN254 does not match") && message.contains("for BLS12-381"),
            "{message}"
        );

        let (proof, public) = (testdata("bn254/circom.proof"), testdata("public.json"));
        let err = cli(&[
            "generate-call",
            "--curve",
            "bls12-381",
            "--proof",
            &proof,
            "--public",
            &public,
        ])
        .unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("--curve BLS12-381 does not match") && message.contains("for BN254"),
            "{message}"
        );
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

    /// Writes `testdata(file)` with its `"curve"` label replaced (or removed for `None`) to a
    /// temporary file and returns its path.
    fn relabeled(file: &str, label: Option<&str>) -> PathBuf {
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(testdata(file)).unwrap()).unwrap();
        let object = json.as_object_mut().unwrap();
        match label {
            Some(label) => object.insert("curve".to_owned(), label.into()),
            None => object.remove("curve"),
        };
        let name = format!(
            "groth16-sol-utils-{}-{}-{}.json",
            std::process::id(),
            file.replace('/', "-"),
            label.unwrap_or("none")
        );
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
        path
    }

    #[test]
    fn unknown_or_missing_curve_label_is_rejected() {
        let public = testdata("public.json");
        for (file, label, curve) in [
            ("bn254/circom.proof", Some("bn254"), None),
            ("bls12_381/circom.proof", None, None),
            // `--curve` cannot fix an unlabeled proof.
            ("bls12_381/circom.proof", None, Some("bls12-381")),
        ] {
            let proof = relabeled(file, label);
            let mut args = vec![
                "generate-call",
                "--proof",
                proof.to_str().unwrap(),
                "--public",
                &public,
            ];
            args.extend(curve.iter().flat_map(|curve| ["--curve", curve]));
            let err = cli(&args).unwrap_err();
            std::fs::remove_file(&proof).unwrap();
            let expected = match label {
                Some(_) => "unknown curve label \"bn254\"",
                None => "has no \"curve\" label",
            };
            assert!(format!("{err:#}").contains(expected), "{err:#}");
        }

        // `--curve` selects the curve of an unlabeled key, as written by `taceo-circom-types`.
        let vk = relabeled("bn254/verification_key.json", None);
        let unlabeled = cli(&[
            "extract-verifier",
            "--curve",
            "bn254",
            "--vk",
            vk.to_str().unwrap(),
        ]);
        std::fs::remove_file(&vk).unwrap();
        let labeled = cli(&[
            "extract-verifier",
            "--vk",
            &testdata("bn254/verification_key.json"),
        ]);
        assert_eq!(unlabeled.unwrap(), labeled.unwrap());
    }
}
