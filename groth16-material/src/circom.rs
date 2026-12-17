//! Provides utilities for loading Circom Groth16 proving keys and generating/verifying Groth16
//! proofs using the `arkworks` ecosystem.
//!
//! - [`CircomGroth16Prover`] is generic over the pairing curve (e.g. `bn254`, `bls12-381`). It
//!   proves from a precomputed witness, for example one loaded from a Circom `.wtns` file.
//! - `CircomGroth16Material` (feature `witness-extension`, not enabled by default) additionally computes
//!   the witness from inputs via `circom-witness-rs`. It supports BN254 only until
//!   `circom-witness-rs` has a release with BLS12-381 support; its curve parameter is bounded
//!   to BN254's scalar field, so other curves fail to compile.

use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ff::UniformRand as _;
use ark_serialize::CanonicalDeserialize as _;
use groth16::CircomReduction;
use groth16::Groth16;
use rand::{CryptoRng, Rng};
use sha2::Digest as _;
use std::path::Path;

use crate::Groth16Error;

#[cfg(feature = "witness-extension")]
mod material;
#[cfg(feature = "witness-extension")]
pub use material::{
    CircomGroth16Material, CircomGroth16MaterialBuilder, CircomGroth16MaterialSerializer,
    MaterialSerializationError, ProofInput,
};

pub use ark_groth16::Proof;
pub use ark_serialize::Compress;
pub use ark_serialize::Validate;
pub use circom_types::groth16::ArkZkey;

/// A black-box function for witness extension over the field `F`.
///
/// For BN254's scalar field this is the same type as [`circom_witness_rs::BlackBoxFunction`].
#[cfg(feature = "witness-extension")]
pub type BlackBoxFunction<F> = std::sync::Arc<dyn Fn(&[F]) -> F + Send + Sync + 'static>;

/// Errors that can occur while loading or parsing a `.zkey` or graph file.
#[derive(Debug, thiserror::Error)]
pub enum ZkeyError {
    /// The SHA-256 fingerprint of the `.zkey` did not match the expected value.
    #[error("invalid zkey - wrong sha256 fingerprint: {0}")]
    ZkeyFingerprintMismatch(String),
    /// The SHA-256 fingerprint of the witness graph did not match the expected value.
    #[error("invalid graph - wrong sha256 fingerprint: {0}")]
    GraphFingerprintMismatch(String),
    /// Could not parse the `.zkey` file.
    #[error("Could not parse zkey - see wrapped error")]
    ZkeyInvalid(#[source] eyre::Report),
    /// Could not parse the graph file.
    #[error(transparent)]
    GraphInvalid(#[from] eyre::Report),
    /// Any I/O error encountered while reading the `.zkey` or graph file
    #[error(transparent)]
    IoError(#[from] std::io::Error),
}

#[cfg(any(feature = "reqwest", feature = "reqwest-blocking"))]
impl From<reqwest::Error> for ZkeyError {
    fn from(value: reqwest::Error) -> Self {
        Self::IoError(std::io::Error::new(std::io::ErrorKind::InvalidData, value))
    }
}

impl From<circom_types::ZkeyParserError> for ZkeyError {
    fn from(value: circom_types::ZkeyParserError) -> Self {
        Self::ZkeyInvalid(eyre::eyre!(value))
    }
}

impl From<ark_serialize::SerializationError> for ZkeyError {
    fn from(value: ark_serialize::SerializationError) -> Self {
        Self::ZkeyInvalid(eyre::eyre!(value))
    }
}

/// Deserializes an arkworks-serialized [`ArkZkey`], checking its SHA-256 fingerprint if given.
///
/// A matching fingerprint skips the (expensive) point validation.
pub(crate) fn deserialize_zkey<P: Pairing>(
    zkey_bytes: &[u8],
    compress: Compress,
    validate: Validate,
    fingerprint: Option<String>,
) -> Result<ArkZkey<P>, ZkeyError> {
    let validate = if let Some(should_fingerprint) = fingerprint {
        let is_fingerprint = hex::encode(sha2::Sha256::digest(zkey_bytes));
        if is_fingerprint != should_fingerprint {
            return Err(ZkeyError::ZkeyFingerprintMismatch(is_fingerprint));
        }
        Validate::No
    } else {
        validate
    };
    Ok(ArkZkey::deserialize_with_mode(
        zkey_bytes, compress, validate,
    )?)
}

/// Curve-generic Groth16 prover for Circom circuits.
///
/// Holds the proving key and constraint matrices. Proofs are generated from a full witness
/// (e.g. `circom_types::Witness::values` parsed from a `.wtns` file), so this type works for any
/// supported pairing curve without a witness extension library.
///
/// # Example
///
/// ```rust,no_run
/// # use taceo_groth16_material::circom::{CircomGroth16Prover, CircomGroth16ProverBuilder, Compress};
/// // `arks.zkey` as written by `convert-zkey-to-ark` for a BLS12-381 zkey (compressed by default).
/// let prover: CircomGroth16Prover<ark_bls12_381::Bls12_381> = CircomGroth16ProverBuilder::new()
///     .compress(Compress::Yes)
///     .build_from_path("./arks.zkey")
///     .expect("can load zkey");
/// # let _ = prover;
/// ```
#[derive(Clone)]
pub struct CircomGroth16Prover<P: Pairing> {
    zkey: ArkZkey<P>,
}

/// Builder for [`CircomGroth16Prover`].
/// Allows configuring compression, validation, and a fingerprint for the `.zkey`.
pub struct CircomGroth16ProverBuilder {
    compress: Compress,
    validate: Validate,
    fingerprint_zkey: Option<String>,
}

impl Default for CircomGroth16ProverBuilder {
    fn default() -> Self {
        Self {
            compress: Compress::No,
            validate: Validate::Yes,
            fingerprint_zkey: None,
        }
    }
}

impl CircomGroth16ProverBuilder {
    /// Creates a new `CircomGroth16ProverBuilder` with default settings.
    ///
    /// Defaults:
    /// - `compress`: `Compress::No`
    /// - `validate`: `Validate::Yes`
    /// - `fingerprint_zkey`: No fingerprint verification of the Zkey.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the compression mode for deserializing the `.zkey` file. See [`ark_serialize::Compress`] for details.
    ///
    /// Must match how the file was written: `convert-zkey-to-ark` writes compressed files
    /// unless run with `--uncompressed`.
    #[must_use]
    pub fn compress(mut self, compress: Compress) -> Self {
        self.compress = compress;
        self
    }

    /// Sets the validation mode for deserializing the `.zkey` file. See [`ark_serialize::Validate`] for details.
    #[must_use]
    pub fn validate(mut self, validate: Validate) -> Self {
        self.validate = validate;
        self
    }

    /// Sets the expected SHA-256 fingerprint for the `.zkey` file. If provided, the fingerprint
    /// is verified during loading and point validation is skipped.
    #[must_use]
    pub fn fingerprint_zkey(mut self, fingerprint_zkey: String) -> Self {
        self.fingerprint_zkey = Some(fingerprint_zkey);
        self
    }

    /// Loads the prover from an arkworks-serialized `.zkey` file.
    ///
    /// # Errors
    ///
    /// Returns an error if the input cannot be read, is truncated, or fails validation.
    pub fn build_from_path<P: Pairing>(
        self,
        zkey_path: impl AsRef<Path>,
    ) -> Result<CircomGroth16Prover<P>, ZkeyError> {
        let zkey_bytes = std::fs::read(zkey_path)?;
        self.build_from_bytes(&zkey_bytes)
    }

    /// Loads the prover from an arkworks-serialized `.zkey` reader.
    ///
    /// # Errors
    ///
    /// Returns an error if the input cannot be read, is truncated, or fails validation.
    pub fn build_from_reader<P: Pairing>(
        self,
        mut zkey_reader: impl std::io::Read,
    ) -> Result<CircomGroth16Prover<P>, ZkeyError> {
        let mut zkey_bytes = Vec::new();
        zkey_reader.read_to_end(&mut zkey_bytes)?;
        self.build_from_bytes(&zkey_bytes)
    }

    /// Loads the prover from in-memory arkworks-serialized `.zkey` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the input is truncated or fails validation.
    pub fn build_from_bytes<P: Pairing>(
        self,
        zkey_bytes: &[u8],
    ) -> Result<CircomGroth16Prover<P>, ZkeyError> {
        let zkey = deserialize_zkey(
            zkey_bytes,
            self.compress,
            self.validate,
            self.fingerprint_zkey,
        )?;
        Ok(CircomGroth16Prover { zkey })
    }

    /// Downloads an arkworks-serialized `.zkey` file from the provided URL and builds the prover.
    ///
    /// # Errors
    ///
    /// Returns an error if the download fails, or the input is truncated or fails validation.
    #[cfg(feature = "reqwest")]
    pub async fn build_from_url<P: Pairing>(
        self,
        zkey_url: impl reqwest::IntoUrl,
    ) -> Result<CircomGroth16Prover<P>, ZkeyError> {
        let zkey_bytes = reqwest::get(zkey_url).await?.bytes().await?;
        self.build_from_bytes(&zkey_bytes)
    }

    /// Downloads an arkworks-serialized `.zkey` file from the provided URL and builds the prover.
    /// Uses the blocking reqwest client.
    ///
    /// # Errors
    ///
    /// Returns an error if the download fails, or the input is truncated or fails validation.
    #[cfg(feature = "reqwest-blocking")]
    pub fn build_from_url_blocking<P: Pairing>(
        self,
        zkey_url: impl reqwest::IntoUrl,
    ) -> Result<CircomGroth16Prover<P>, ZkeyError> {
        let zkey_bytes = reqwest::blocking::get(zkey_url)?.bytes()?;
        self.build_from_bytes(&zkey_bytes)
    }
}

impl<P: Pairing> From<ArkZkey<P>> for CircomGroth16Prover<P> {
    fn from(zkey: ArkZkey<P>) -> Self {
        Self { zkey }
    }
}

impl<P: Pairing> CircomGroth16Prover<P> {
    /// Returns a reference to the underlying [`ArkZkey`].
    #[must_use]
    pub fn zkey(&self) -> &ArkZkey<P> {
        &self.zkey
    }

    /// Verifies a Groth16 proof and accompanying public inputs using the verification key.
    ///
    /// # Errors
    ///
    /// Returns [`Groth16Error::InvalidProof`] if the proof does not verify.
    pub fn verify_proof(
        &self,
        proof: &Proof<P>,
        public_inputs: &[P::ScalarField],
    ) -> Result<(), Groth16Error> {
        Groth16::verify(&self.zkey.pk.vk, proof, public_inputs)
            .map_err(|_| Groth16Error::InvalidProof)
    }
}

impl<P, C1, C2> CircomGroth16Prover<P>
where
    P: Pairing<
            G1 = Projective<C1>,
            G1Affine = Affine<C1>,
            G2 = Projective<C2>,
            G2Affine = Affine<C2>,
        >,
    C1: SWCurveConfig<ScalarField = P::ScalarField>,
    C2: SWCurveConfig<ScalarField = P::ScalarField>,
{
    /// Generates a Groth16 proof from a full witness.
    ///
    /// Returns the proof and the public inputs (`witness[1..num_instance_variables]`).
    ///
    /// Neither checks that the witness satisfies the constraints nor verifies the proof: a
    /// full-length witness that does not satisfy the circuit yields `Ok` with a proof that fails
    /// [`Self::verify_proof`]. Call it if the witness is not trusted.
    ///
    /// # Errors
    ///
    /// Returns an error if the witness length does not match the constraint matrices, or if the
    /// constraint matrices do not match the proving key.
    pub fn generate_proof_from_witness<R: Rng + CryptoRng>(
        &self,
        witness: &[P::ScalarField],
        rng: &mut R,
    ) -> Result<(Proof<P>, Vec<P::ScalarField>), Groth16Error> {
        let r = P::ScalarField::rand(rng);
        let s = P::ScalarField::rand(rng);

        let (matrices, pk) = self.zkey.as_inner();
        let proof = Groth16::prove::<CircomReduction>(pk, r, s, matrices, witness)
            .map_err(Groth16Error::ProofGeneration)?;

        let inputs = witness[1..matrices.num_instance_variables].to_vec();
        Ok((proof, inputs))
    }
}
