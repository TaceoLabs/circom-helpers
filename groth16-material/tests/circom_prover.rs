//! End-to-end tests for the curve-generic [`CircomGroth16Prover`]: load a Circom `.zkey` and
//! `.wtns`, prove, and verify, for every supported curve.

use std::{fs::File, path::PathBuf};

use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_serialize::CanonicalSerialize as _;
use circom_types::{
    CheckElement, Witness,
    groth16::{ArkZkey, Zkey},
    traits::CircomArkworksPairingBridge,
};
use taceo_groth16_material::{
    Groth16Error,
    circom::{CircomGroth16Prover, CircomGroth16ProverBuilder, Compress, ZkeyError},
};

#[test]
fn bn254_prove_and_verify_from_wtns() -> eyre::Result<()> {
    prove_and_verify::<Bn254, _, _>("bn254")
}

#[test]
fn bls12_381_prove_and_verify_from_wtns() -> eyre::Result<()> {
    prove_and_verify::<Bls12_381, _, _>("bls12_381")
}

#[test]
fn bn254_witness_is_rejected_for_bls12_381() {
    let result = Witness::<ark_bls12_381::Fr>::from_reader(
        File::open(kat("bn254", "witness.wtns")).unwrap(),
    );
    assert!(
        result.is_err(),
        "a bn254 witness must not parse as bls12-381"
    );
}

#[test]
fn zkey_fingerprint_mismatch_is_rejected() {
    let result = CircomGroth16ProverBuilder::new()
        .fingerprint_zkey("00".repeat(32))
        .build_from_bytes::<Bls12_381>(&ark_zkey_bytes::<Bls12_381>("bls12_381", Compress::No));
    assert!(
        matches!(result, Err(ZkeyError::ZkeyFingerprintMismatch(_))),
        "a wrong zkey fingerprint must be rejected"
    );
}

/// `convert-zkey-to-ark` writes compressed files by default; they need `Compress::Yes`.
#[test]
fn compressed_zkey_requires_compress_yes() {
    let bytes = ark_zkey_bytes::<Bls12_381>("bls12_381", Compress::Yes);
    assert!(
        CircomGroth16ProverBuilder::new()
            .build_from_bytes::<Bls12_381>(&bytes)
            .is_err(),
        "a compressed zkey must not load with the uncompressed default"
    );
}

#[cfg(feature = "witness-extension")]
mod material {
    use super::*;
    use ruint::aliases::U256;
    use std::collections::HashMap;
    use taceo_groth16_material::circom::{CircomGroth16Material, CircomGroth16MaterialBuilder};

    #[test]
    fn prove_from_inputs_and_round_trip_graph() {
        let inputs = HashMap::from([
            ("a".to_owned(), vec![U256::from(3u64)]),
            ("b".to_owned(), vec![U256::from(11u64)]),
        ]);
        let expected = witness::<Bn254>("bn254");
        for curve in ["bn254", "bn254.v0_3"] {
            let material = load(curve).unwrap();
            assert_eq!(
                material.generate_witness(&inputs).unwrap(),
                expected,
                "{curve}"
            );
            let (proof, public) = material
                .generate_proof(&inputs, &mut rand::thread_rng())
                .unwrap();
            check_proof(public, |values| material.verify_proof(&proof, values));
            let (key, bytes) = material.serializer().to_bytes().unwrap();
            assert_eq!(bytes, graph(curve), "preserve original graph bytes");
            let reloaded = CircomGroth16MaterialBuilder::<Bn254>::new()
                .build_from_bytes(&key, &bytes)
                .unwrap();
            assert_eq!(
                reloaded.generate_witness(&inputs).unwrap(),
                expected,
                "{curve}"
            );
        }
    }

    #[test]
    fn bls12_381_graph_is_rejected() {
        assert!(
            matches!(load("bls12_381"), Err(ZkeyError::GraphInvalid(_))),
            "wrong graph field"
        );
    }

    fn load(curve: &str) -> Result<CircomGroth16Material<Bn254>, ZkeyError> {
        CircomGroth16MaterialBuilder::new().build_from_bytes(
            &ark_zkey_bytes::<Bn254>("bn254", Compress::No),
            &graph(curve),
        )
    }

    // Built from tests/fixtures/multiplier.circom with the TaceoLabs fork of
    // circom-witness-graph-builder [--prime bls12381]. The v0_3 fixture uses the
    // circom-witness-rs 0.3.0 format for the same circuit.
    fn graph(curve: &str) -> Vec<u8> {
        std::fs::read(format!("tests/fixtures/multiplier.{curve}.graph"))
            .expect("read multiplier graph")
    }
}

fn prove_and_verify<P, C1, C2>(curve: &str) -> eyre::Result<()>
where
    P: Pairing<
            G1 = Projective<C1>,
            G1Affine = Affine<C1>,
            G2 = Projective<C2>,
            G2Affine = Affine<C2>,
        > + CircomArkworksPairingBridge,
    C1: SWCurveConfig<ScalarField = P::ScalarField>,
    C2: SWCurveConfig<ScalarField = P::ScalarField>,
{
    let witness = witness::<P>(curve);
    let mut rng = rand::thread_rng();
    for compress in [Compress::No, Compress::Yes] {
        let bytes = ark_zkey_bytes::<P>(curve, compress);
        let prover: CircomGroth16Prover<P> = CircomGroth16ProverBuilder::new()
            .compress(compress)
            .build_from_bytes(&bytes)?;
        let (proof, inputs) = prover.generate_proof_from_witness(&witness, &mut rng)?;
        check_proof(inputs, |values| prover.verify_proof(&proof, values));
        let short_witness = &witness[..witness.len() - 1];
        assert!(
            matches!(
                prover.generate_proof_from_witness(short_witness, &mut rng),
                Err(Groth16Error::ProofGeneration(_))
            ),
            "a truncated witness must be rejected"
        );
    }
    Ok(())
}

fn check_proof<F: ark_ff::PrimeField>(
    mut inputs: Vec<F>,
    verify: impl Fn(&[F]) -> Result<(), Groth16Error>,
) {
    assert_eq!(inputs, [F::from(33u64)], "output of 3 * 11");
    verify(&inputs).expect("valid proof for the original inputs");
    inputs[0] += F::ONE;
    assert!(
        matches!(verify(&inputs), Err(Groth16Error::InvalidProof)),
        "proof must fail with a changed public input"
    );
}

fn ark_zkey_bytes<P: CircomArkworksPairingBridge>(curve: &str, compress: Compress) -> Vec<u8> {
    let zkey = Zkey::<P>::from_reader(
        File::open(kat(curve, "circuit.zkey")).expect("open circuit.zkey"),
        CheckElement::Yes,
    )
    .expect("parse circuit.zkey");
    let mut bytes = Vec::new();
    ArkZkey::from(zkey)
        .serialize_with_mode(&mut bytes, compress)
        .expect("serialize ArkZkey");
    bytes
}

fn witness<P: Pairing>(curve: &str) -> Vec<P::ScalarField> {
    Witness::<P::ScalarField>::from_reader(
        File::open(kat(curve, "witness.wtns")).expect("open witness.wtns"),
    )
    .expect("parse witness.wtns")
    .values
}

fn kat(curve: &str, file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../circom-types/kats/groth16")
        .join(curve)
        .join(file)
}
