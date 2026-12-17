// SPDX-License-Identifier: MIT
pragma solidity {{ config.pragma_version }};
// Memory-safe assembly requires Solidity 0.8.13 or newer.
pragma solidity >=0.8.13;

/// @notice Groth16 verifier for BLS12-381 on an EVM with EIP-2537 (Prague or later).
/// @notice Proofs are A, B, C as eight Fp values: 64 bytes each (512, EIP-2537) for
/// verifyProof, or 48 bytes each (384, packed) for verifyPackedProof.
contract Verifier {
    error PublicInputNotInField();
    error PublicInputLengthInvalid();
    error ProofInvalid();
    /// @dev A precompile call failed or returned an unexpected response.
    /// The EVM does not distinguish malformed input from insufficient gas here.
    error PrecompileCallFailed();

    uint256 constant NUM_PUBLIC_INPUTS = {{ num_public }};
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// @dev Four (G1, G2) pairs of 384 bytes each.
    uint256 constant PAIRS_SIZE = {{ pairs_size }};

    /// @dev Write one EIP-2537 G1 point and its big-endian 32-byte scalar to MSM input.
    function writeMSMTerm(bytes memory msmInput, uint256 offset, bytes memory point, uint256 scalar) internal pure {
        assembly ("memory-safe") {
            let dst := add(add(msmInput, 0x20), offset)
            let src := add(point, 0x20)
            mstore(dst, mload(src))
            mstore(add(dst, 0x20), mload(add(src, 0x20)))
            mstore(add(dst, 0x40), mload(add(src, 0x40)))
            mstore(add(dst, 0x60), mload(add(src, 0x60)))
            mstore(add(dst, 0x80), scalar)
        }
    }

    /// @notice Verify a Groth16 proof for the public inputs in IC order.
    /// @param proof 512 bytes: A (128), B (256), C (128), with 64-byte big-endian Fp values.
    /// @param input Public inputs in the order of the verification key's IC points after IC[0].
    /// @dev Reverts on an invalid proof or out-of-field input. A precompile error,
    /// missing precompile, or insufficient gas may revert with PrecompileCallFailed.
    function verifyProof(bytes calldata proof, uint256[] calldata input) external view {
        if (proof.length != 512) revert ProofInvalid();
        bytes memory pairs = new bytes(PAIRS_SIZE);
        assembly ("memory-safe") {
            calldatacopy(add(pairs, 0x20), proof.offset, 512)
        }
        verify(pairs, input);
    }

    /// @notice Verify a Groth16 proof given as eight 48-byte big-endian Fp values.
    /// @param proof 384 bytes in verifyProof's order (A.x, A.y, B.x.c0, B.x.c1, B.y.c0,
    /// B.y.c1, C.x, C.y) without the 16 zero bytes EIP-2537 puts before each value.
    /// @param input Public inputs in the order of the verification key's IC points after IC[0].
    /// @dev Sends 128 fewer calldata bytes than verifyProof. The verifier pads the values in
    /// memory; errors are the same as for verifyProof.
    function verifyPackedProof(bytes calldata proof, uint256[] calldata input) external view {
        if (proof.length != 384) revert ProofInvalid();
        // `new bytes` is zero-filled, so only the low 48 bytes of each 64-byte slot are written.
        bytes memory pairs = new bytes(PAIRS_SIZE);
        assembly ("memory-safe") {
            let dst := add(pairs, 0x30)
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                calldatacopy(add(dst, mul(i, 64)), add(proof.offset, mul(i, 48)), 48)
            }
        }
        verify(pairs, input);
    }

    /// @dev `pairs` holds the 512-byte EIP-2537 proof (A, B, C) in its first 512 bytes and is
    /// otherwise zero. Fills in -delta, alpha, -beta, the linear combination and -gamma, then
    /// checks e(A, B) * e(C, -delta) * e(alpha, -beta) * e(LC, -gamma) == 1.
    /// G2 Fp2 values are c0 then c1, as required by EIP-2537.
    function verify(bytes memory pairs, uint256[] calldata input) internal view {
        if (input.length != NUM_PUBLIC_INPUTS) revert PublicInputLengthInvalid();

        // G1 MSM input: (IC[0], 1), followed by (IC[i + 1], input[i]).
        bytes memory msmInput = new bytes(160 * (NUM_PUBLIC_INPUTS + 1));
        writeMSMTerm(
            msmInput,
            0,
            hex"{{ ic[0] }}",
            1
        );
{% for point in ic %}{% if loop.index0 > 0 %}
        if (input[{{ loop.index0 - 1 }}] >= R) revert PublicInputNotInField();
        writeMSMTerm(
            msmInput,
            {{ loop.index0 * 160 }},
            hex"{{ point }}",
            input[{{ loop.index0 - 1 }}]
        );
{% endif %}{% endfor %}
        bool msmSuccess;
        assembly ("memory-safe") {
            // The MSM writes the linear combination straight into its pair slot. Yul evaluates
            // arguments right to left, so the return size is checked in a separate statement.
            msmSuccess := staticcall(gas(), 0x0c, add(msmInput, 0x20), mload(msmInput), add(pairs, {{ lc_offset + 32 }}), 128)
            msmSuccess := and(msmSuccess, eq(returndatasize(), 128))
        }
        if (!msmSuccess) revert PrecompileCallFailed();

        bool pairingSuccess;
        uint256 pairingResult;
        assembly ("memory-safe") {
            let p := add(pairs, 0x20)
{% for (offset, word) in pair_constants %}            mstore(add(p, {{ offset }}), 0x{{ word }})
{% endfor %}            pairingSuccess := staticcall(gas(), 0x0f, p, {{ pairs_size }}, 0x00, 0x20)
            pairingSuccess := and(pairingSuccess, eq(returndatasize(), 0x20))
            pairingResult := mload(0x00)
        }
        if (!pairingSuccess) revert PrecompileCallFailed();
        if (pairingResult != 1) revert ProofInvalid();
    }
}
{# Askama drops the final newline; this line keeps one after the closing brace. #}
