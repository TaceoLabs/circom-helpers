//! End-to-end tests for the curve-generic [`CircomGroth16Prover`]: load a Circom `.zkey` and
//! `.wtns`, prove, and verify, for every supported curve.
#![allow(clippy::unwrap_used, reason = "test helpers panic on broken fixtures")]

use std::{fs::File, path::PathBuf};

use ark_ec::pairing::Pairing;
use ark_ec::short_weierstrass::{Affine, Projective, SWCurveConfig};
use ark_ff::One as _;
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

fn kat(curve: &str, file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../circom-types/kats/groth16")
        .join(curve)
        .join(file)
}

fn ark_zkey_bytes<P: Pairing + CircomArkworksPairingBridge>(
    curve: &str,
    compress: Compress,
) -> Vec<u8> {
    let zkey = Zkey::<P>::from_reader(
        File::open(kat(curve, "circuit.zkey")).unwrap(),
        CheckElement::Yes,
    )
    .unwrap();
    let mut bytes = Vec::new();
    ArkZkey::from(zkey)
        .serialize_with_mode(&mut bytes, compress)
        .unwrap();
    bytes
}

fn prove_and_verify<P, C1, C2>(curve: &str)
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
    let prover: CircomGroth16Prover<P> = CircomGroth16ProverBuilder::new()
        .build_from_bytes(&ark_zkey_bytes::<P>(curve, Compress::No))
        .unwrap();
    let witness =
        Witness::<P::ScalarField>::from_reader(File::open(kat(curve, "witness.wtns")).unwrap())
            .unwrap();

    let mut rng = rand::thread_rng();
    let (proof, public_inputs) = prover
        .generate_proof_from_witness(&witness.values, &mut rng)
        .unwrap();
    prover.verify_proof(&proof, &public_inputs).unwrap();

    let mut wrong_inputs = public_inputs;
    wrong_inputs[0] += P::ScalarField::one();
    assert!(
        matches!(
            prover.verify_proof(&proof, &wrong_inputs),
            Err(Groth16Error::InvalidProof)
        ),
        "proof must not verify with a wrong public input"
    );

    let short_witness = &witness.values[..witness.values.len() - 1];
    assert!(
        matches!(
            prover.generate_proof_from_witness(short_witness, &mut rng),
            Err(Groth16Error::ProofGeneration(_))
        ),
        "a truncated witness must be rejected"
    );
}

#[test]
fn bn254_prove_and_verify_from_wtns() {
    prove_and_verify::<ark_bn254::Bn254, _, _>("bn254");
}

#[test]
fn bls12_381_prove_and_verify_from_wtns() {
    prove_and_verify::<ark_bls12_381::Bls12_381, _, _>("bls12_381");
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
        .build_from_bytes::<ark_bls12_381::Bls12_381>(&ark_zkey_bytes::<ark_bls12_381::Bls12_381>(
            "bls12_381",
            Compress::No,
        ));
    assert!(
        matches!(result, Err(ZkeyError::ZkeyFingerprintMismatch(_))),
        "a wrong zkey fingerprint must be rejected"
    );
}

/// `convert-zkey-to-ark` writes compressed files by default; they need `Compress::Yes`.
#[test]
fn compressed_zkey_requires_compress_yes() {
    let bytes = ark_zkey_bytes::<ark_bls12_381::Bls12_381>("bls12_381", Compress::Yes);
    assert!(
        CircomGroth16ProverBuilder::new()
            .build_from_bytes::<ark_bls12_381::Bls12_381>(&bytes)
            .is_err(),
        "a compressed zkey must not load with the uncompressed default"
    );
    let prover: CircomGroth16Prover<ark_bls12_381::Bls12_381> = CircomGroth16ProverBuilder::new()
        .compress(Compress::Yes)
        .build_from_bytes(&bytes)
        .unwrap();
    let witness = Witness::<ark_bls12_381::Fr>::from_reader(
        File::open(kat("bls12_381", "witness.wtns")).unwrap(),
    )
    .unwrap();
    let (proof, public_inputs) = prover
        .generate_proof_from_witness(&witness.values, &mut rand::thread_rng())
        .unwrap();
    prover.verify_proof(&proof, &public_inputs).unwrap();
}
