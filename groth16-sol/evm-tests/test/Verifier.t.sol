// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Verifier} from "../src/Verifier.sol";
import {BlsFixture} from "./BlsFixture.sol";

contract VerifierTest {
    Verifier private immutable verifier = new Verifier();

    function inputs() internal pure returns (uint256[] memory values) {
        values = new uint256[](3);
        values[0] = 1;
        values[1] = 4;
        values[2] = 8;
    }

    function selectorOf(bytes memory revertData) internal pure returns (bytes4 selector) {
        require(revertData.length == 4, "unexpected error length");
        assembly ("memory-safe") {
            selector := mload(add(revertData, 0x20))
        }
    }

    function expectError(bytes memory proof, uint256[] memory values, bytes4 expected) internal view {
        (bool success, bytes memory result) = address(verifier).staticcall{gas: 500_000}(
            abi.encodeCall(Verifier.verifyProof, (proof, values))
        );
        require(!success, "unexpectedly accepted proof");
        require(selectorOf(result) == expected, "unexpected error selector");
    }

    function test_real_proof_with_three_inputs() public view {
        verifier.verifyProof(BlsFixture.proof(), inputs());
    }

    function test_altered_public_input() public view {
        uint256[] memory values = inputs();
        values[0] = 2;
        expectError(BlsFixture.proof(), values, Verifier.ProofInvalid.selector);
    }

    function test_public_input_order() public view {
        uint256[] memory values = inputs();
        values[0] = 4;
        values[1] = 1;
        expectError(BlsFixture.proof(), values, Verifier.ProofInvalid.selector);
    }

    function test_public_input_outside_fr() public view {
        uint256[] memory values = inputs();
        values[2] = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
        expectError(BlsFixture.proof(), values, Verifier.PublicInputNotInField.selector);
    }

    function test_wrong_public_input_count() public view {
        uint256[] memory values = new uint256[](2);
        expectError(BlsFixture.proof(), values, Verifier.PublicInputLengthInvalid.selector);
    }

    function test_truncated_proof() public view {
        bytes memory proof = new bytes(511);
        expectError(proof, inputs(), Verifier.ProofInvalid.selector);
    }

    /// A valid proof sent with too little gas must never be reported as ProofInvalid.
    function test_low_gas_is_not_proof_invalid() public view {
        bytes memory callData = abi.encodeCall(Verifier.verifyProof, (BlsFixture.proof(), inputs()));
        bool sawPrecompileCallFailure;
        bool sawSuccess;
        // Higher limits only succeed too, so stop at the first success.
        for (uint256 gasLimit = 0; gasLimit <= 400_000 && !sawSuccess; gasLimit += 500) {
            (bool success, bytes memory result) = address(verifier).staticcall{gas: gasLimit}(callData);
            if (success) {
                sawSuccess = true;
                continue;
            }
            if (result.length == 0) continue; // ran out of gas in the verifier itself
            bytes4 selector = selectorOf(result);
            require(selector != Verifier.ProofInvalid.selector, "valid proof reported as ProofInvalid");
            require(selector == Verifier.PrecompileCallFailed.selector, "unexpected error selector");
            sawPrecompileCallFailure = true;
        }
        require(sawPrecompileCallFailure, "gas sweep never hit PrecompileCallFailed");
        require(sawSuccess, "gas sweep never succeeded");
    }

    function test_malformed_point() public view {
        bytes memory proof = BlsFixture.proof();
        proof[16] = 0xff;
        expectError(proof, inputs(), Verifier.PrecompileCallFailed.selector);
    }
}
