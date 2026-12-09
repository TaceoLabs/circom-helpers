// SPDX-License-Identifier: MIT
pragma solidity {{ config.pragma_version }};
// Memory-safe assembly requires Solidity 0.8.13 or newer.
pragma solidity >=0.8.13;

/// @notice Groth16 verifier for BLS12-381 on an EVM with EIP-2537 (Prague or later).
/// @notice The proof is 512 uncompressed EIP-2537 bytes in A, B, C order.
contract Verifier {
    error PublicInputNotInField();
    error PublicInputLengthInvalid();
    error ProofInvalid();
    /// @dev A precompile call failed or returned an unexpected response.
    /// The EVM does not distinguish malformed input from insufficient gas here.
    error PrecompileCallFailed();

    uint256 constant NUM_PUBLIC_INPUTS = {{ num_public }};
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    /// @dev Write one EIP-2537 G1 point and its big-endian 32-byte scalar to MSM input.
    function writeMSMTerm(bytes memory msmInput, uint256 offset, bytes memory point, uint256 scalar)
        internal pure
    {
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
        if (input.length != NUM_PUBLIC_INPUTS) revert PublicInputLengthInvalid();

        // G1 MSM input: (IC[0], 1), followed by (IC[i + 1], input[i]).
        bytes memory msmInput = new bytes(160 * (NUM_PUBLIC_INPUTS + 1));
        writeMSMTerm(msmInput, 0, hex"{{ ic[0] }}", 1);
{% for point in ic %}{% if loop.index0 > 0 %}
        if (input[{{ loop.index0 - 1 }}] >= R) revert PublicInputNotInField();
        writeMSMTerm(msmInput, {{ loop.index0 * 160 }}, hex"{{ point }}", input[{{ loop.index0 - 1 }}]);
{% endif %}{% endfor %}

        (bool msmSuccess, bytes memory linearCombination) = address(0x0c).staticcall(msmInput);
        if (!msmSuccess || linearCombination.length != 128) revert PrecompileCallFailed();

        // e(A, B) * e(C, -delta) * e(alpha, -beta) * e(LC, -gamma) == 1.
        // G2 Fp2 values are c0 then c1, as required by EIP-2537.
        bytes memory pairs = abi.encodePacked(
            proof,
            hex"{{ delta_neg }}",
            hex"{{ alpha }}",
            hex"{{ beta_neg }}",
            linearCombination,
            hex"{{ gamma_neg }}"
        );
        (bool pairingSuccess, bytes memory pairingResult) = address(0x0f).staticcall(pairs);
        if (!pairingSuccess || pairingResult.length != 32) revert PrecompileCallFailed();
        if (abi.decode(pairingResult, (uint256)) != 1) revert ProofInvalid();
    }
}
