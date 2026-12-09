// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {BnVerifier} from "../src/BnVerifier.sol";
import {BnFixture} from "./BnFixture.sol";

/// @notice Checks the generated BN254 verifier against a real Circom proof.
contract BnVerifierTest {
    BnVerifier private immutable verifier = new BnVerifier();

    function inputs() internal pure returns (uint256[3] memory values) {
        values = [uint256(1), 4, 8];
    }

    function test_bn_uncompressed_proof() public view {
        verifier.verifyProof(BnFixture.proof(), inputs());
    }

    function test_bn_compressed_proof() public view {
        verifier.verifyCompressedProof(BnFixture.compressedProof(), inputs());
    }

    function test_bn_rejects_altered_input() public view {
        uint256[3] memory values = inputs();
        values[0] = 2;
        (bool success, bytes memory result) = address(verifier).staticcall(
            abi.encodeCall(BnVerifier.verifyProof, (BnFixture.proof(), values))
        );
        require(!success && result.length == 4, "altered input accepted");
        bytes4 selector;
        assembly ("memory-safe") {
            selector := mload(add(result, 0x20))
        }
        require(selector == BnVerifier.ProofInvalid.selector, "wrong error");
    }
}
