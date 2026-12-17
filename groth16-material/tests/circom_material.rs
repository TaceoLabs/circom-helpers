//! End-to-end tests for [`CircomGroth16Material`]: compute the witness from inputs with a
//! witness graph, compare it with Circom's own `.wtns`, prove, and verify.
//!
//! The material supports BN254 only until `circom-witness-rs` has a release with BLS12-381
//! support; BLS12-381 proving is covered by the `circom_prover` tests.
//!
//! `tests/fixtures/multiplier.circom` compiles to the same `.r1cs` as the circom-types KATs. Its
//! graphs were built with `circom-witness-graph-builder [--prime bls12381]` from the `TaceoLabs`
//! fork of circom-witness-rs; the BLS12-381 graph is only used to check that it is rejected.
//! `multiplier.bn254.v0_3.graph` is the same circuit in circom-witness-rs 0.3.0's format.
#![allow(clippy::unwrap_used, reason = "test helpers panic on broken fixtures")]

use std::{collections::HashMap, fs::File, path::PathBuf};

use ark_bn254::{Bn254, Fr};
use ark_ff::One as _;
use ark_serialize::CanonicalSerialize as _;
use circom_types::{
    CheckElement, Witness,
    groth16::{ArkZkey, Zkey},
};
use ruint::aliases::U256;
use taceo_groth16_material::{
    Groth16Error,
    circom::{CircomGroth16Material, CircomGroth16MaterialBuilder, Compress, ZkeyError},
};

fn kat(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../circom-types/kats/groth16/bn254")
        .join(file)
}

fn graph_bytes(curve: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(format!("multiplier.{curve}.graph")),
    )
    .unwrap()
}

fn ark_zkey_bytes() -> Vec<u8> {
    let zkey =
        Zkey::<Bn254>::from_reader(File::open(kat("circuit.zkey")).unwrap(), CheckElement::Yes)
            .unwrap();
    let mut bytes = Vec::new();
    ArkZkey::from(zkey)
        .serialize_with_mode(&mut bytes, Compress::No)
        .unwrap();
    bytes
}

fn inputs() -> HashMap<String, Vec<U256>> {
    HashMap::from([
        ("a".to_owned(), vec![U256::from(3u64)]),
        ("b".to_owned(), vec![U256::from(11u64)]),
    ])
}

#[test]
fn bn254_material_proves_from_inputs() {
    let material: CircomGroth16Material<Bn254> = CircomGroth16MaterialBuilder::new()
        .build_from_bytes(&ark_zkey_bytes(), &graph_bytes("bn254"))
        .unwrap();

    let witness = material.generate_witness(&inputs()).unwrap();
    let expected = Witness::<Fr>::from_reader(File::open(kat("witness.wtns")).unwrap()).unwrap();
    assert_eq!(
        witness, expected.values,
        "the graph must reproduce Circom's witness"
    );

    let mut rng = rand::thread_rng();
    let (proof, public_inputs) = material.generate_proof(&inputs(), &mut rng).unwrap();
    assert_eq!(
        public_inputs,
        vec![Fr::from(33u64)],
        "the public output is a * b"
    );
    material.verify_proof(&proof, &public_inputs).unwrap();

    let mut wrong_inputs = public_inputs;
    wrong_inputs[0] += Fr::one();
    assert!(
        matches!(
            material.verify_proof(&proof, &wrong_inputs),
            Err(Groth16Error::InvalidProof)
        ),
        "proof must not verify with a wrong public input"
    );

    // The serializer writes back the graph it was built from, so the material round-trips.
    let (zkey_bytes, serialized_graph) = material.serializer().to_bytes().unwrap();
    assert_eq!(
        serialized_graph,
        graph_bytes("bn254"),
        "the serializer must write back the original graph"
    );
    let reloaded: CircomGroth16Material<Bn254> = CircomGroth16MaterialBuilder::new()
        .build_from_bytes(&zkey_bytes, &serialized_graph)
        .unwrap();
    assert_eq!(
        reloaded.generate_witness(&inputs()).unwrap(),
        witness,
        "reloaded material must compute the same witness"
    );
}

/// Graphs from circom-witness-rs 0.3.0 and earlier still load.
#[test]
fn legacy_v0_3_graph_is_supported() {
    let material: CircomGroth16Material<Bn254> = CircomGroth16MaterialBuilder::new()
        .build_from_bytes(&ark_zkey_bytes(), &graph_bytes("bn254.v0_3"))
        .unwrap();
    let expected = Witness::<Fr>::from_reader(File::open(kat("witness.wtns")).unwrap()).unwrap();
    assert_eq!(
        material.generate_witness(&inputs()).unwrap(),
        expected.values
    );
}

/// A graph built for BLS12-381 must not be evaluated over BN254's field.
#[test]
fn bls12_381_graph_is_rejected() {
    let result = CircomGroth16MaterialBuilder::<Bn254>::new()
        .build_from_bytes(&ark_zkey_bytes(), &graph_bytes("bls12_381"));
    assert!(
        matches!(result, Err(ZkeyError::GraphInvalid(_))),
        "a BLS12-381 graph must not load as BN254"
    );
}
