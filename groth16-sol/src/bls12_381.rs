//! EIP-2537 encoding and verifier generation for BLS12-381.

use ark_bls12_381::{Fq, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Proof;

fn encode_fp(value: &Fq) -> [u8; 64] {
    let bytes = value.into_bigint().to_bytes_be();
    let mut encoded = [0u8; 64];
    encoded[64 - bytes.len()..].copy_from_slice(&bytes);
    encoded
}

fn encode_g1(point: &G1Affine) -> [u8; 128] {
    let mut encoded = [0u8; 128];
    if let Some((x, y)) = point.xy() {
        encoded[..64].copy_from_slice(&encode_fp(&x));
        encoded[64..].copy_from_slice(&encode_fp(&y));
    }
    encoded
}

fn encode_g2(point: &G2Affine) -> [u8; 256] {
    let mut encoded = [0u8; 256];
    if let Some((x, y)) = point.xy() {
        encoded[..64].copy_from_slice(&encode_fp(&x.c0));
        encoded[64..128].copy_from_slice(&encode_fp(&x.c1));
        encoded[128..192].copy_from_slice(&encode_fp(&y.c0));
        encoded[192..].copy_from_slice(&encode_fp(&y.c1));
    }
    encoded
}

/// Encode an uncompressed BLS12-381 Groth16 proof as 512 EIP-2537 bytes.
///
/// The byte order is `A.x || A.y || B.x.c0 || B.x.c1 || B.y.c0 || B.y.c1 || C.x || C.y`.
/// Each Fp value occupies 64 big-endian bytes. The point at infinity is all zeroes.
#[must_use]
pub fn prepare_uncompressed_bls12_381_proof(proof: &Proof<ark_bls12_381::Bls12_381>) -> [u8; 512] {
    let mut encoded = [0u8; 512];
    encoded[..128].copy_from_slice(&encode_g1(&proof.a));
    encoded[128..384].copy_from_slice(&encode_g2(&proof.b));
    encoded[384..].copy_from_slice(&encode_g1(&proof.c));
    encoded
}

#[cfg(feature = "template")]
mod template {
    use ark_bls12_381::Bls12_381;
    use ark_groth16::VerifyingKey;
    use askama::Template;

    use super::{encode_g1, encode_g2};
    use crate::SolidityVerifierConfig;

    /// A BLS12-381 verification key without the required constant IC point.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InvalidBls12_381VerifyingKey;

    impl core::fmt::Display for InvalidBls12_381VerifyingKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("BLS12-381 verification key has no constant IC point")
        }
    }

    impl core::error::Error for InvalidBls12_381VerifyingKey {}

    /// Context for rendering a BLS12-381 Groth16 Solidity verifier.
    ///
    /// Construct it with [`Self::new`] and render it with [`askama::Template`].
    #[derive(Debug, Clone, Template)]
    #[template(path = "../templates/bls12_381_verifier.sol", escape = "none")]
    pub struct Bls12_381SolidityVerifierContext {
        /// Solidity output configuration.
        pub config: SolidityVerifierConfig,
        num_public: usize,
        ic: Vec<String>,
        alpha: String,
        beta_neg: String,
        gamma_neg: String,
        delta_neg: String,
    }

    impl Bls12_381SolidityVerifierContext {
        /// Prepare a verification key for template rendering.
        ///
        /// # Errors
        ///
        /// Returns an error if the key has no constant IC point.
        pub fn new(
            vk: &VerifyingKey<Bls12_381>,
            config: SolidityVerifierConfig,
        ) -> Result<Self, InvalidBls12_381VerifyingKey> {
            let num_public = vk
                .gamma_abc_g1
                .len()
                .checked_sub(1)
                .ok_or(InvalidBls12_381VerifyingKey)?;
            Ok(Self {
                config,
                num_public,
                ic: vk
                    .gamma_abc_g1
                    .iter()
                    .map(|p| alloy_primitives::hex::encode(encode_g1(p)))
                    .collect(),
                alpha: alloy_primitives::hex::encode(encode_g1(&vk.alpha_g1)),
                beta_neg: alloy_primitives::hex::encode(encode_g2(&-vk.beta_g2)),
                gamma_neg: alloy_primitives::hex::encode(encode_g2(&-vk.gamma_g2)),
                delta_neg: alloy_primitives::hex::encode(encode_g2(&-vk.delta_g2)),
            })
        }
    }
}

#[cfg(feature = "template")]
pub use template::{Bls12_381SolidityVerifierContext, InvalidBls12_381VerifyingKey};

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::{Bls12_381, Fq};
    use ark_ec::AffineRepr;
    use ark_groth16::VerifyingKey;

    #[test]
    fn point_encoding_uses_eip_2537_order_and_width() {
        let g1 = G1Affine::generator();
        let encoded = encode_g1(&g1);
        assert_eq!(&encoded[..16], &[0u8; 16]);
        assert_eq!(&encoded[64..80], &[0u8; 16]);
        assert_eq!(&encoded[16..64], &g1.x.into_bigint().to_bytes_be()[..]);
        assert_eq!(&encode_g1(&G1Affine::identity()), &[0u8; 128]);

        let g2 = G2Affine::generator();
        let encoded = encode_g2(&g2);
        for (i, coefficient) in [g2.x.c0, g2.x.c1, g2.y.c0, g2.y.c1].into_iter().enumerate() {
            assert_eq!(&encoded[i * 64..i * 64 + 16], &[0u8; 16]);
            assert_eq!(
                &encoded[i * 64 + 16..(i + 1) * 64],
                &coefficient.into_bigint().to_bytes_be()[..]
            );
        }
        assert_eq!(&encode_g2(&G2Affine::identity()), &[0u8; 256]);
        assert_eq!(encode_fp(&Fq::from(1))[63], 1);
    }

    #[cfg(feature = "template")]
    #[test]
    fn empty_ic_is_rejected() {
        let vk = VerifyingKey::<Bls12_381> {
            alpha_g1: G1Affine::identity(),
            beta_g2: G2Affine::identity(),
            gamma_g2: G2Affine::identity(),
            delta_g2: G2Affine::identity(),
            gamma_abc_g1: vec![],
        };
        assert_eq!(
            Bls12_381SolidityVerifierContext::new(&vk, crate::SolidityVerifierConfig::default())
                .unwrap_err(),
            InvalidBls12_381VerifyingKey
        );
    }
}
