//! Circom material: witness extension via `circom-witness-rs` plus a [`CircomGroth16Prover`].

use ark_bn254::Fr;
use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ff::AdditiveGroup as _;
use ark_ff::Field as _;
use ark_ff::LegendreSymbol;
use ark_ff::PrimeField as _;
use ark_serialize::CanonicalSerialize as _;
use circom_witness_rs::Graph;
use rand::{CryptoRng, Rng};
use ruint::aliases::U256;
use sha2::Digest as _;
use std::io::Write as _;
use std::ops::Shr;
use std::sync::Arc;
use std::{collections::HashMap, path::Path};

use super::{
    ArkZkey, BlackBoxFunction, CircomGroth16Prover, Compress, Proof, Validate, ZkeyError,
    deserialize_zkey,
};
use crate::Groth16Error;

/// Trait for preparing proof inputs for zk-SNARK circuits.
///
/// The `prepare_input` method converts the implementing type into a
/// `HashMap<String, Vec<U256>>`, which is the expected format for proof inputs for Circom.
pub trait ProofInput {
    /// Prepares the input for zk-SNARK proof generation.
    ///
    /// Returns a `HashMap<String, Vec<U256>>` representing the input.
    ///
    /// # Example
    /// ```rust
    /// # use std::collections::HashMap;
    /// # use ruint::aliases::U256;
    /// # use taceo_groth16_material::circom::ProofInput;
    ///
    /// struct MyInput {
    ///    a: U256,
    ///    b: U256,
    /// }
    ///
    /// impl ProofInput for MyInput {
    ///     fn prepare_input(&self) -> HashMap<String, Vec<U256>> {
    ///         let mut input = HashMap::new();
    ///         input.insert("a".to_string(), vec![self.a]);
    ///         input.insert("b".to_string(), vec![self.b]);
    ///         input
    ///     }
    /// }
    /// ```
    fn prepare_input(&self) -> HashMap<String, Vec<U256>>;
}

impl<S: std::hash::BuildHasher> ProofInput for HashMap<String, Vec<U256>, S> {
    fn prepare_input(&self) -> HashMap<String, Vec<U256>> {
        self.iter()
            .map(|(name, values)| (name.clone(), values.clone()))
            .collect()
    }
}

/// Errors that can occur while serializing [`CircomGroth16Material`] into bytes/files.
#[derive(Debug, thiserror::Error)]
pub enum MaterialSerializationError {
    /// Could not serialize the `.zkey` bytes.
    #[error("could not serialize zkey - see wrapped error")]
    ZkeySerialization(#[source] ark_serialize::SerializationError),
    /// Any I/O error encountered while writing the serialized bytes.
    #[error(transparent)]
    IoError(#[from] std::io::Error),
}

/// Groth16 proving material for a Circom circuit, with witness extension from structured inputs.
///
/// BN254 only (`P::ScalarField` must be BN254's `Fr`), because `circom-witness-rs` evaluates
/// witness graphs over that field. For BLS12-381, compute the witness elsewhere and prove with
/// [`CircomGroth16Prover`].
///
/// ```compile_fail
/// let _ = taceo_groth16_material::circom::CircomGroth16MaterialBuilder::<ark_bls12_381::Bls12_381>::new();
/// ```
#[derive(Clone)]
pub struct CircomGroth16Material<P: Pairing<ScalarField = Fr>> {
    prover: CircomGroth16Prover<P>,
    /// The graph for witness extension
    graph: Graph,
    /// The serialized graph the material was built from, written back by the serializer.
    /// Shared, so cloning the material does not copy it.
    graph_bytes: Arc<[u8]>,
    /// The black-box functions needed for witness extension
    bbfs: HashMap<String, BlackBoxFunction<P::ScalarField>>,
}

/// Builder for `CircomGroth16Material`.
/// Allows configuring options like compression, validation, fingerprints, and black-box functions.
///
/// The curve is a type parameter; name it on the builder or on the binding. Only BN254 is
/// supported (see [`CircomGroth16Material`]).
///
/// # Example
///
/// ```rust,no_run
/// # use taceo_groth16_material::circom::{CircomGroth16MaterialBuilder, Compress, Validate};
/// use ark_bn254::Bn254;
///
/// let material = CircomGroth16MaterialBuilder::<Bn254>::new()
///                  .compress(Compress::No)
///                  .validate(Validate::Yes)
///                  .fingerprint_zkey("d1bc8d3ba4afc7e109612cb73acbdddac052c93025aa1f82942edabb7deb82a1".to_owned())
///                  .build_from_paths("./circuit.zkey", "./circuit.graph");
/// ```
pub struct CircomGroth16MaterialBuilder<P: Pairing<ScalarField = Fr>> {
    compress: Compress,
    validate: Validate,
    fingerprint_zkey: Option<String>,
    fingerprint_graph: Option<String>,
    bbfs: HashMap<String, BlackBoxFunction<P::ScalarField>>,
}

/// Builder-style serializer for exporting [`CircomGroth16Material`] into binary representations.
pub struct CircomGroth16MaterialSerializer<'a, P: Pairing<ScalarField = Fr>> {
    material: &'a CircomGroth16Material<P>,
    compress: Compress,
}

impl<P: Pairing<ScalarField = Fr>> Default for CircomGroth16MaterialBuilder<P> {
    fn default() -> Self {
        Self {
            compress: Compress::No,
            validate: Validate::Yes,
            fingerprint_zkey: None,
            fingerprint_graph: None,
            bbfs: HashMap::default(),
        }
    }
}

impl<P: Pairing<ScalarField = Fr>> CircomGroth16MaterialBuilder<P> {
    /// Creates a new `CircomGroth16MaterialBuilder` for curve `P` with default settings.
    ///
    /// Defaults:
    /// - `compress`: `Compress::No`
    /// - `validate`: `Validate::Yes`
    /// - `fingerprint_zkey`: No fingerprint verification of the Zkey.
    /// - `fingerprint_graph`: No fingerprint verification of the graph.
    /// - `bbfs`: No black-box functions.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the compression mode for deserializing the `.zkey` file. See [`ark_serialize::Compress`] for details.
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

    /// Sets the expected SHA-256 fingerprint for the `.zkey` file. If provided, the fingerprint will be verified during loading.
    #[must_use]
    pub fn fingerprint_zkey(mut self, fingerprint_zkey: String) -> Self {
        self.fingerprint_zkey = Some(fingerprint_zkey);
        self
    }

    /// Sets the expected SHA-256 fingerprint for the graph file. If provided, the fingerprint will be verified during loading.
    #[must_use]
    pub fn fingerprint_graph(mut self, fingerprint_graph: String) -> Self {
        self.fingerprint_graph = Some(fingerprint_graph);
        self
    }

    /// Adds custom black-box functions for witness extension. See [`circom_witness_rs::BlackBoxFunction`] for details.
    #[must_use]
    pub fn add_bbfs(mut self, bbfs: HashMap<String, BlackBoxFunction<P::ScalarField>>) -> Self {
        self.bbfs.extend(bbfs);
        self
    }

    /// Adds the standard black-box function `bbf_inv` for field inversion.
    ///
    /// The function implements the following Circom logic:
    /// ```text
    /// function bbf_inv(in) {
    ///     return in!=0 ? 1/in : 0;
    /// }
    /// ```
    #[must_use]
    pub fn bbf_inv(mut self) -> Self {
        self.bbfs.insert(
            "bbf_inv".to_string(),
            Arc::new(move |args: &[P::ScalarField]| -> P::ScalarField {
                // function bbf_inv(in) {
                //     return in!=0 ? 1/in : 0;
                // }
                args[0].inverse().unwrap_or(P::ScalarField::ZERO)
            }),
        );

        self
    }

    /// Adds a black-box function `bbf_legendre` that returns the Legendre symbol of its input:
    /// 0 for zero, 1 for a quadratic residue, and -1 for a non-residue.
    #[must_use]
    pub fn bbf_legendre(mut self) -> Self {
        self.bbfs.insert(
            "bbf_legendre".to_string(),
            Arc::new(move |args: &[P::ScalarField]| -> P::ScalarField {
                match args[0].legendre() {
                    LegendreSymbol::Zero => P::ScalarField::ZERO,
                    LegendreSymbol::QuadraticResidue => P::ScalarField::ONE,
                    LegendreSymbol::QuadraticNonResidue => -P::ScalarField::ONE,
                }
            }),
        );

        self
    }

    /// Adds a black-box function `bbf_sqrt_unchecked` for computing the square root of a field element.
    #[must_use]
    pub fn bbf_sqrt_unchecked(mut self) -> Self {
        self.bbfs.insert(
            "bbf_sqrt_unchecked".to_string(),
            Arc::new(move |args: &[P::ScalarField]| -> P::ScalarField {
                args[0].sqrt().unwrap_or(P::ScalarField::ZERO)
            }),
        );
        self
    }

    /// Adds a black-box function `bbf_sqrt_input` for selecting between two field elements based on a condition.
    ///
    /// The function implements the following Circom logic:
    /// ```text
    /// function bbf_sqrt_input(l, a, na) {
    ///   if (l != -1) {
    ///     return a;
    ///   } else {
    ///     return na;
    ///   }
    /// }
    /// ```
    #[must_use]
    pub fn bbf_sqrt_input(mut self) -> Self {
        self.bbfs.insert(
            "bbf_sqrt_input".to_string(),
            Arc::new(move |args: &[P::ScalarField]| -> P::ScalarField {
                // function bbf_sqrt_input(l, a, na) {
                //     if (l != -1) {
                //         return a;
                //     } else {
                //         return na;
                //     }
                // }
                if args[0] == -P::ScalarField::ONE {
                    args[2]
                } else {
                    args[1]
                }
            }),
        );
        self
    }

    /// Adds a black-box function `bbf_num_2_bits_helper`.
    ///
    /// The function implements the following Circom logic:
    /// ```text
    /// function bbf_num_2_bits_helper(in, i) {
    ///     return (in >> i) & 1;
    /// }
    /// ```
    #[must_use]
    pub fn bbf_num_2_bits_helper(mut self) -> Self {
        self.bbfs.insert(
            "bbf_num_2_bits_helper".to_string(),
            Arc::new(move |args: &[P::ScalarField]| -> P::ScalarField {
                // function bbf_num_2_bits_helper(in, i) {
                //     return (in >> i) & 1;
                // }
                let a = U256::from_limbs(args[0].into_bigint().0);
                let b = U256::from_limbs(args[1].into_bigint().0);
                let ls_limb = b.as_limbs()[0];
                let bit = a.shr(usize::try_from(ls_limb).unwrap_or(usize::MAX)) & U256::from(1);
                if bit == U256::ZERO {
                    P::ScalarField::ZERO
                } else {
                    P::ScalarField::ONE
                }
            }),
        );
        self
    }

    /// Loads the Groth16 material from `.zkey` and graph files and verifies their fingerprints if provided.
    ///
    /// # Errors
    ///
    /// Returns [`ZkeyError::IoError`] if a file cannot be read; otherwise as [`Self::build_from_bytes`].
    pub fn build_from_paths(
        self,
        zkey_path: impl AsRef<Path>,
        graph_path: impl AsRef<Path>,
    ) -> Result<CircomGroth16Material<P>, ZkeyError> {
        let zkey_bytes = std::fs::read(zkey_path)?;
        let graph_bytes = std::fs::read(graph_path)?;
        self.build_from_bytes(&zkey_bytes, &graph_bytes)
    }

    /// Builds Groth16 material directly from `.zkey` and graph readers.
    ///
    /// # Errors
    ///
    /// Returns [`ZkeyError::IoError`] if a reader fails; otherwise as [`Self::build_from_bytes`].
    pub fn build_from_reader(
        self,
        mut zkey_reader: impl std::io::Read,
        mut graph_reader: impl std::io::Read,
    ) -> Result<CircomGroth16Material<P>, ZkeyError> {
        let mut zkey_bytes = Vec::new();
        zkey_reader.read_to_end(&mut zkey_bytes)?;
        let mut graph_bytes = Vec::new();
        graph_reader.read_to_end(&mut graph_bytes)?;
        self.build_from_bytes(&zkey_bytes, &graph_bytes)
    }

    /// Builds Groth16 material directly from in-memory `.zkey` and graph bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ZkeyError::ZkeyFingerprintMismatch`] or [`ZkeyError::GraphFingerprintMismatch`]
    /// if a configured fingerprint does not match, [`ZkeyError::ZkeyInvalid`] if the `.zkey`
    /// does not deserialize, and [`ZkeyError::GraphInvalid`] if the graph does not load.
    pub fn build_from_bytes(
        self,
        zkey_bytes: &[u8],
        graph_bytes: &[u8],
    ) -> Result<CircomGroth16Material<P>, ZkeyError> {
        let zkey = deserialize_zkey(
            zkey_bytes,
            self.compress,
            self.validate,
            self.fingerprint_zkey,
        )?;
        if let Some(should_fingerprint) = self.fingerprint_graph {
            let is_fingerprint = hex::encode(sha2::Sha256::digest(graph_bytes));
            if is_fingerprint != should_fingerprint {
                return Err(ZkeyError::GraphFingerprintMismatch(is_fingerprint));
            }
        }
        let graph = circom_witness_rs::init_graph(graph_bytes).map_err(ZkeyError::GraphInvalid)?;
        Ok(CircomGroth16Material {
            prover: CircomGroth16Prover::from(zkey),
            graph,
            graph_bytes: Arc::from(graph_bytes),
            bbfs: self.bbfs,
        })
    }

    /// Downloads `.zkey` and graph files from the provided URLs and builds the Groth16 material.
    ///
    /// # Errors
    ///
    /// Returns [`ZkeyError::IoError`] if a download fails; otherwise as [`Self::build_from_bytes`].
    #[cfg(feature = "reqwest")]
    pub async fn build_from_urls(
        self,
        zkey_url: impl reqwest::IntoUrl,
        graph_url: impl reqwest::IntoUrl,
    ) -> Result<CircomGroth16Material<P>, ZkeyError> {
        let zkey_bytes = reqwest::get(zkey_url).await?.bytes().await?;
        let graph_bytes = reqwest::get(graph_url).await?.bytes().await?;
        self.build_from_bytes(&zkey_bytes, &graph_bytes)
    }

    /// Downloads `.zkey` and graph files from the provided URLs and builds the Groth16 material. Uses the blocking reqwest client.
    ///
    /// # Errors
    ///
    /// Returns [`ZkeyError::IoError`] if a download fails; otherwise as [`Self::build_from_bytes`].
    #[cfg(feature = "reqwest-blocking")]
    pub fn build_from_urls_blocking(
        self,
        zkey_url: impl reqwest::IntoUrl,
        graph_url: impl reqwest::IntoUrl,
    ) -> Result<CircomGroth16Material<P>, ZkeyError> {
        let zkey_bytes = reqwest::blocking::get(zkey_url)?.bytes()?;
        let graph_bytes = reqwest::blocking::get(graph_url)?.bytes()?;
        self.build_from_bytes(&zkey_bytes, &graph_bytes)
    }
}

impl<P: Pairing<ScalarField = Fr>> CircomGroth16Material<P> {
    /// Creates a serializer for exporting the loaded `.zkey` and graph into binary blobs.
    ///
    /// By default, `.zkey` bytes are serialized with [`Compress::No`].
    ///
    /// # Example
    /// ```rust,no_run
    /// # use taceo_groth16_material::circom::{CircomGroth16Material, Compress};
    /// # let material: CircomGroth16Material<ark_bn254::Bn254> = unimplemented!();
    /// let (zkey_bytes, graph_bytes) = material
    ///     .serializer()
    ///     .compress(Compress::No)
    ///     .to_bytes()
    ///     .expect("can serialize material");
    /// # let _ = (zkey_bytes, graph_bytes);
    /// ```
    #[must_use]
    pub fn serializer(&self) -> CircomGroth16MaterialSerializer<'_, P> {
        CircomGroth16MaterialSerializer {
            material: self,
            compress: Compress::No,
        }
    }

    /// Returns a reference to the underlying [`ArkZkey`].
    #[must_use]
    pub fn zkey(&self) -> &ArkZkey<P> {
        self.prover.zkey()
    }

    /// Computes a witness vector from a circuit graph and inputs.
    ///
    /// # Errors
    ///
    /// Returns [`Groth16Error::WitnessGeneration`] if the inputs do not match the graph or a
    /// black-box function the graph needs is missing.
    pub fn generate_witness(
        &self,
        inputs: &impl ProofInput,
    ) -> Result<Vec<P::ScalarField>, Groth16Error> {
        let witness = circom_witness_rs::calculate_witness(
            inputs.prepare_input(),
            &self.graph,
            Some(&self.bbfs),
        )
        .map_err(Groth16Error::WitnessGeneration)?
        .into_iter()
        .map(|v| P::ScalarField::from(ark_ff::BigInt(v.into_limbs())))
        .collect::<Vec<_>>();
        Ok(witness)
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
        self.prover.verify_proof(proof, public_inputs)
    }
}

impl<P, C1, C2> CircomGroth16Material<P>
where
    P: Pairing<
            ScalarField = Fr,
            G1 = Projective<C1>,
            G1Affine = Affine<C1>,
            G2 = Projective<C2>,
            G2Affine = Affine<C2>,
        >,
    C1: SWCurveConfig<ScalarField = P::ScalarField>,
    C2: SWCurveConfig<ScalarField = P::ScalarField>,
{
    /// Generates a Groth16 proof from a full witness. The proof is not verified; see
    /// [`CircomGroth16Prover::generate_proof_from_witness`].
    ///
    /// # Errors
    ///
    /// Returns [`Groth16Error::ProofGeneration`] if the witness does not fit the proving key.
    pub fn generate_proof_from_witness<R: Rng + CryptoRng>(
        &self,
        witness: &[P::ScalarField],
        rng: &mut R,
    ) -> Result<(Proof<P>, Vec<P::ScalarField>), Groth16Error> {
        self.prover.generate_proof_from_witness(witness, rng)
    }

    /// Generates a Groth16 proof from structured inputs.
    ///
    /// This internally computes the witness using the provided inputs and then generates the proof.
    ///
    /// # Errors
    ///
    /// Returns [`Groth16Error::WitnessGeneration`] or [`Groth16Error::ProofGeneration`], as
    /// [`Self::generate_witness`] and [`Self::generate_proof_from_witness`].
    pub fn generate_proof<R: Rng + CryptoRng>(
        &self,
        inputs: &impl ProofInput,
        rng: &mut R,
    ) -> Result<(Proof<P>, Vec<P::ScalarField>), Groth16Error> {
        let witness = self.generate_witness(inputs)?;
        self.generate_proof_from_witness(&witness, rng)
    }
}

impl<P: Pairing<ScalarField = Fr>> CircomGroth16MaterialSerializer<'_, P> {
    /// Sets the compression mode for serializing the `.zkey` bytes.
    #[must_use]
    pub fn compress(mut self, compress: Compress) -> Self {
        self.compress = compress;
        self
    }

    /// Serializes the material into `(zkey_bytes, graph_bytes)`.
    ///
    /// The graph bytes are the graph file the material was built from, unchanged.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use taceo_groth16_material::circom::{CircomGroth16Material, Compress};
    /// # let material: CircomGroth16Material<ark_bn254::Bn254> = unimplemented!();
    /// let (_zkey_bytes, _graph_bytes) = material
    ///     .serializer()
    ///     .compress(Compress::No)
    ///     .to_bytes()
    ///     .expect("can export bytes");
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`MaterialSerializationError::ZkeySerialization`] if the `.zkey` cannot be
    /// serialized.
    pub fn to_bytes(self) -> Result<(Vec<u8>, Vec<u8>), MaterialSerializationError> {
        let mut zkey_bytes = Vec::new();
        let mut graph_bytes = Vec::new();
        self.to_writer(&mut zkey_bytes, &mut graph_bytes)?;
        Ok((zkey_bytes, graph_bytes))
    }

    /// Serializes and writes the material into `.zkey` and graph writers.
    ///
    /// # Errors
    ///
    /// Returns [`MaterialSerializationError::ZkeySerialization`] if the `.zkey` cannot be
    /// serialized or written, and [`MaterialSerializationError::IoError`] if writing the graph
    /// fails.
    pub fn to_writer(
        self,
        mut zkey_writer: impl std::io::Write,
        mut graph_writer: impl std::io::Write,
    ) -> Result<(), MaterialSerializationError> {
        self.material
            .prover
            .zkey()
            .serialize_with_mode(&mut zkey_writer, self.compress)
            .map_err(MaterialSerializationError::ZkeySerialization)?;
        graph_writer.write_all(&self.material.graph_bytes)?;
        Ok(())
    }

    /// Serializes and writes the material into `.zkey` and graph files.
    ///
    /// # Errors
    ///
    /// Returns [`MaterialSerializationError::IoError`] if a file cannot be created or written;
    /// otherwise as [`Self::to_writer`].
    pub fn to_paths(
        self,
        zkey_path: impl AsRef<Path>,
        graph_path: impl AsRef<Path>,
    ) -> Result<(), MaterialSerializationError> {
        let zkey_file = std::fs::File::create(zkey_path)?;
        let graph_file = std::fs::File::create(graph_path)?;
        let mut zkey_writer = std::io::BufWriter::new(zkey_file);
        let mut graph_writer = std::io::BufWriter::new(graph_file);
        self.to_writer(&mut zkey_writer, &mut graph_writer)?;
        zkey_writer.flush()?;
        graph_writer.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Bn254;

    #[test]
    fn standard_bbfs() {
        let bbfs = CircomGroth16MaterialBuilder::<Bn254>::new()
            .bbf_inv()
            .bbf_legendre()
            .bbf_sqrt_unchecked()
            .bbf_sqrt_input()
            .bbf_num_2_bits_helper()
            .bbfs;
        let call = |name: &str, args: &[Fr]| bbfs[name](args);

        assert_eq!(call("bbf_inv", &[Fr::from(4u64)]) * Fr::from(4u64), Fr::ONE);
        assert_eq!(call("bbf_inv", &[Fr::ZERO]), Fr::ZERO);
        assert_eq!(call("bbf_legendre", &[Fr::from(4u64)]), Fr::ONE);
        assert_eq!(call("bbf_legendre", &[Fr::ZERO]), Fr::ZERO);
        let root = call("bbf_sqrt_unchecked", &[Fr::from(9u64)]);
        assert_eq!(root * root, Fr::from(9u64));
        assert_eq!(
            call(
                "bbf_sqrt_input",
                &[-Fr::ONE, Fr::from(2u64), Fr::from(3u64)]
            ),
            Fr::from(3u64)
        );
        assert_eq!(
            call("bbf_sqrt_input", &[Fr::ONE, Fr::from(2u64), Fr::from(3u64)]),
            Fr::from(2u64)
        );
        // -1 is the 254-bit modulus minus one: bit 253 is set, bit 254 is not.
        let minus_one = -Fr::ONE;
        assert_eq!(
            call("bbf_num_2_bits_helper", &[minus_one, Fr::from(253u64)]),
            Fr::ONE
        );
        assert_eq!(
            call("bbf_num_2_bits_helper", &[minus_one, Fr::from(254u64)]),
            Fr::ZERO
        );
        assert_eq!(
            call("bbf_num_2_bits_helper", &[Fr::from(5u64), Fr::from(1u64)]),
            Fr::ZERO
        );
        assert_eq!(
            call("bbf_num_2_bits_helper", &[Fr::from(5u64), Fr::from(2u64)]),
            Fr::ONE
        );
    }
}
