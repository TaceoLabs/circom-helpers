// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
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

    uint256 constant NUM_PUBLIC_INPUTS = 3;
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
        writeMSMTerm(msmInput, 0, hex"0000000000000000000000000000000009b8c976ee9d519dd33e131afaf3493474a7bd965a0b2aea9eb158383552d2117b21de5aa050f3fec14d60cd85a9fa3e000000000000000000000000000000000bcfbad73dae65390b7f46d346869aeafc9ee83ebddc2c530bde48f118f75ccb17bc8418443ca6a6b84a382b95453bb8", 1);

        if (input[0] >= R) revert PublicInputNotInField();
        writeMSMTerm(msmInput, 160, hex"000000000000000000000000000000000b2981372df797ed06b177133c8225b47c3cc3b721cb6437487b9521b147635c36615c26f0def6f758d35f5bfd6499720000000000000000000000000000000008ee47f4d9e9bf7c84da50559b2810ff742534ed03189f1653fc2e4eb4a2a775491776c9e067673d0ea5773a9898d07f", input[0]);

        if (input[1] >= R) revert PublicInputNotInField();
        writeMSMTerm(msmInput, 320, hex"000000000000000000000000000000000cb557bae0544161972d53a277a97ed3c5ecb5d652686c55c00eecd07368fb5ed38a70a5c573ba4e4bae4e7b176d4c8900000000000000000000000000000000194454a327ea7befe93b6268e40cc99859461b8b4d8ec8b37c4c315cf87d8a9417e16348e9a3fbdcbeaf75d27ba56d5d", input[1]);

        if (input[2] >= R) revert PublicInputNotInField();
        writeMSMTerm(msmInput, 480, hex"000000000000000000000000000000000d2d02064ec3d04a3027899cb8e8d42abfa4451a2891f29033660930f602cc3f652bf3c9dbae97aa2c41ed3c90fa2e99000000000000000000000000000000000088434451cdd40df088426fc8cfbe56b8081474fa63a087b79a009d02097ffcf0bfd032a9afdb50e459e356c1fd58e0", input[2]);


        (bool msmSuccess, bytes memory linearCombination) = address(0x0c).staticcall(msmInput);
        if (!msmSuccess || linearCombination.length != 128) revert PrecompileCallFailed();

        // e(A, B) * e(C, -delta) * e(alpha, -beta) * e(LC, -gamma) == 1.
        // G2 Fp2 values are c0 then c1, as required by EIP-2537.
        bytes memory pairs = abi.encodePacked(
            proof,
            hex"0000000000000000000000000000000007f63b3d0d7274a3ccff289a1330d93fbfc708bad12b18cd4fc0447eb1c9f2ce4da682849db36494ec8d877545bf9f060000000000000000000000000000000010ed6b70491ea93e2385336608cbc7dc5cf0142c484621f3d89edcb8e752fecd778f0026e7399f4ed6186deadd6fee100000000000000000000000000000000012806d5b955bc9d58758783f83f03621b7ef5bf18655527741a57d403c0836a7961844193e775040f726b54afc24f40a0000000000000000000000000000000005f833863b43e52b0e754971c38783580999e0c9d193e46417e4aa6bcc5b1291506cc1504925e4027736a7ffe6e84e57",
            hex"0000000000000000000000000000000003b9e7d95221580ea8d9c3cebe22f4b63510757cf834540e0ef8bf19a52607c85466c6a15991d74236e31f089137f1900000000000000000000000000000000014c348d384d04dff21eea950fb957f86aa5a72af5d49406bb66d6f665ac9334f4993257f4234fe904997100d8878d8de",
            hex"0000000000000000000000000000000007e26353932b3ba4426ca1cd99e1d8a64b7d68712b91b215c0d9cbb2a22d7a3be20dfcc2f943c0be17bf5f80a4e90d21000000000000000000000000000000000a38ef3a9d9833c929e8d1f7815baa3506799c400bf49751cf8e263387d19a73fe2b37fc6c6c32891536bcd1e436366b000000000000000000000000000000001886e367d944534cee822db76092f42e1b3e7310c05eadc9d692ac0ca3848cffdbadb2ba8063227f83744341327e6fd800000000000000000000000000000000056272cbd348215f82e7bc3fb98e78fc4edc8944020d6f1ae2c026c85215a3abe445108a0403c538c503cde837a0424a",
            linearCombination,
            hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed"
        );
        (bool pairingSuccess, bytes memory pairingResult) = address(0x0f).staticcall(pairs);
        if (!pairingSuccess || pairingResult.length != 32) revert PrecompileCallFailed();
        if (abi.decode(pairingResult, (uint256)) != 1) revert ProofInvalid();
    }
}
