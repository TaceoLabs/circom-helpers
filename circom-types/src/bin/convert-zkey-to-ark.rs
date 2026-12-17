//! Converts a circom groth16 `.zkey` file into the arkworks serialization format.

use std::{
    fs::File,
    io::{BufReader, BufWriter, Read},
    path::PathBuf,
};

use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_serialize::CanonicalSerialize;
use clap::{Parser, ValueEnum};
use taceo_circom_types::groth16::ArkZkey;
use taceo_circom_types::traits::CircomArkworksPairingBridge;
use taceo_circom_types::{CheckElement, ZkeyParserError, groth16::Zkey};

fn install_tracing() {
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::{
        EnvFilter,
        fmt::{self},
    };

    let fmt_layer = fmt::layer().with_target(false).with_line_number(false);
    let filter_layer = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new("info"))
        .expect("`info` is a valid filter");

    tracing_subscriber::registry()
        .with(filter_layer)
        .with(fmt_layer)
        .init();
}

/// The curve of the `.zkey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Curve {
    /// BN254 (circom's `bn128`). Only for existing deployments.
    Bn254,
    /// BLS12-381.
    #[value(name = "bls12-381")]
    Bls12_381,
}

enum CurveZkey {
    Bn254(Box<Zkey<Bn254>>),
    Bls12_381(Box<Zkey<Bls12_381>>),
}

/// The configuration for the Zkey Conversion functionality.
///
/// It can be configured via environment variables or command line arguments using `clap`.
#[derive(Parser, Debug)]
pub struct ZkeyConvertConfig {
    /// Path to the zkey.
    #[clap(long, env = "ZKEY_PATH")]
    pub zkey_path: PathBuf,

    /// Output path to the matrices file.
    #[clap(long, env = "MATRICES_PATH")]
    pub matrices_path: Option<PathBuf>,

    /// Output path to the proving key file.
    #[clap(long, env = "PROVING_KEY_PATH")]
    pub pk_path: Option<PathBuf>,

    /// Path to the ark-zkey file.
    #[clap(long, env = "ARKS_ZKEY_PATH", default_value = "arks.zkey")]
    pub arks_zkey_path: PathBuf,

    /// Use uncompressed serialization
    #[clap(long, env = "UNCOMPRESSED")]
    pub uncompressed: bool,

    /// Expected curve. Detected from the zkey if not given; if given, the zkey must match it.
    #[clap(long, env = "CURVE", value_enum)]
    pub curve: Option<Curve>,
}

fn main() -> eyre::Result<()> {
    install_tracing();
    let config = ZkeyConvertConfig::parse();
    tracing::info!("Loading zkey at {}", config.zkey_path.display());
    let zkey = read_zkey(
        || File::open(&config.zkey_path).map(BufReader::new),
        config.curve,
    )?;
    tracing::info!("Loaded {} zkey", zkey.curve().display_name());
    match zkey {
        CurveZkey::Bn254(zkey) => {
            tracing::warn!(
                "BN254 should be treated as insecure (Ethereum Foundation advisory, 2026-12-06); \
                 use it only for existing deployments and prefer bls12-381 for new ones"
            );
            convert(&config, *zkey)
        }
        CurveZkey::Bls12_381(zkey) => convert(&config, *zkey),
    }
}

/// Try BLS12-381 first unless a curve was specified. Only a header mismatch
/// permits a second attempt, which must start with a fresh reader.
fn read_zkey<R: Read>(
    open: impl Fn() -> std::io::Result<R>,
    requested: Option<Curve>,
) -> eyre::Result<CurveZkey> {
    for curve in [Curve::Bls12_381, Curve::Bn254] {
        if requested.is_some_and(|expected| expected != curve) {
            continue;
        }
        let reader = open()?;
        let parsed = match curve {
            Curve::Bls12_381 => Zkey::from_reader(reader, CheckElement::No)
                .map(|key| CurveZkey::Bls12_381(Box::new(key))),
            Curve::Bn254 => Zkey::from_reader(reader, CheckElement::No)
                .map(|key| CurveZkey::Bn254(Box::new(key))),
        };
        match parsed {
            Ok(key) => return Ok(key),
            Err(
                ZkeyParserError::InvalidPrimeInHeader | ZkeyParserError::UnexpectedByteSize(..),
            ) => {
                if requested.is_some() {
                    eyre::bail!("--curve {} does not match the zkey", curve.display_name());
                }
            }
            Err(err) => return Err(eyre::Report::from(err)),
        }
    }
    eyre::bail!("zkey is for an unsupported curve; expected BN254 or BLS12-381")
}

fn convert<P: CircomArkworksPairingBridge>(
    config: &ZkeyConvertConfig,
    zkey: Zkey<P>,
) -> eyre::Result<()> {
    let ark_zkey = ArkZkey::from(zkey);
    tracing::info!("Converted zkey");
    let compress = if config.uncompressed {
        ark_serialize::Compress::No
    } else {
        ark_serialize::Compress::Yes
    };

    if let Some(matrices_path) = &config.matrices_path {
        ark_zkey
            .matrices
            .serialize_with_mode(BufWriter::new(File::create(matrices_path)?), compress)?;
        tracing::info!("Serialized matrices to {}", matrices_path.display());
    }

    if let Some(pk_path) = &config.pk_path {
        ark_zkey
            .pk
            .serialize_with_mode(File::create(pk_path)?, compress)?;
        tracing::info!("Serialized proving key to {}", pk_path.display());
    }

    ark_zkey.serialize_with_mode(File::create(&config.arks_zkey_path)?, compress)?;
    tracing::info!(
        "Serialized arks-zkey to {}",
        config.arks_zkey_path.display()
    );

    Ok(())
}

impl CurveZkey {
    const fn curve(&self) -> Curve {
        match self {
            Self::Bn254(_) => Curve::Bn254,
            Self::Bls12_381(_) => Curve::Bls12_381,
        }
    }
}

impl Curve {
    const fn display_name(self) -> &'static str {
        match self {
            Self::Bn254 => "BN254",
            Self::Bls12_381 => "BLS12-381",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{BigInteger as _, PrimeField as _};

    #[test]
    fn detect_and_check_curve() -> eyre::Result<()> {
        for (dir, curve, other) in [
            ("bn254", Curve::Bn254, Curve::Bls12_381),
            ("bls12_381", Curve::Bls12_381, Curve::Bn254),
        ] {
            let zkey = kat_zkey(dir)?;
            for requested in [None, Some(curve)] {
                assert_eq!(read(&zkey, requested)?.curve(), curve, "{dir}");
            }
            let err = read(&zkey, Some(other)).err().unwrap();
            assert_eq!(
                err.to_string(),
                format!("--curve {} does not match the zkey", other.display_name())
            );
        }
        Ok(())
    }

    #[test]
    fn unknown_prime_is_rejected() -> eyre::Result<()> {
        let mut zkey = kat_zkey("bn254")?;
        // Change the lowest byte of the base-field prime `q` in the header.
        let q = ark_bn254::Fq::MODULUS.to_bytes_le();
        let at = zkey.windows(q.len()).position(|w| w == q).unwrap();
        zkey[at] ^= 1;
        let err = read(&zkey, None).err().unwrap();
        assert!(err.to_string().contains("unsupported curve"), "{err}");
        Ok(())
    }

    fn read(zkey: &[u8], requested: Option<Curve>) -> eyre::Result<CurveZkey> {
        read_zkey(|| Ok(zkey), requested)
    }

    fn kat_zkey(dir: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(format!(
            "{}/kats/groth16/{dir}/circuit.zkey",
            env!("CARGO_MANIFEST_DIR")
        ))
    }
}
