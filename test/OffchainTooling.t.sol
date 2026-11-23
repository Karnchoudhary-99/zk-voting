// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";

/// @title OffchainToolingTest — the Python tool agrees with the contracts
/// @notice Cross-language check: `tools/voter_tool.py` generated
///   `tools/fixtures/voter-set.json` (seed 42) and
///   `tools/fixtures/voter-proofs.json`. This test reads both files and
///   verifies, on-chain, that every fixture commitment matches its
///   secrets, that the fixture root is the Merkle root of the fixture
///   commitments, and that every Python-built proof verifies. If the
///   tool and the contracts ever drift, this test goes red.
contract OffchainToolingTest is Test {
    string internal constant VOTERS = "tools/fixtures/voter-set.json";
    string internal constant PROOFS = "tools/fixtures/voter-proofs.json";

    // The root `voter_tool.py root` prints for the seed-42 fixture.
    bytes32 internal constant EXPECTED_ROOT = 0xb475aee5e49a5c022b66b25eb3928df14f71fbe5f3db23fe6d835f7dfcc0816c;

    function _key(string memory base, uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(base, "[", vm.toString(i), "].", field);
    }

    function test_fixtureCommitmentsMatchSecrets() public view {
        string memory json = vm.readFile(VOTERS);
        uint256 count = vm.parseJsonUint(json, ".count");
        for (uint256 i = 0; i < count; ++i) {
            uint256 secret = vm.parseJsonUint(json, _key(".voters", i, "secret"));
            uint256 nullifierSecret = vm.parseJsonUint(json, _key(".voters", i, "nullifier_secret"));
            bytes32 commitment = vm.parseJsonBytes32(json, _key(".voters", i, "commitment"));
            assertEq(Identity.computeCommitment(secret, nullifierSecret), commitment);
        }
    }

    function test_fixtureRootMatchesMerkleLibrary() public view {
        string memory json = vm.readFile(VOTERS);
        uint256 count = vm.parseJsonUint(json, ".count");
        bytes32[] memory leaves = new bytes32[](count);
        for (uint256 i = 0; i < count; ++i) {
            leaves[i] = vm.parseJsonBytes32(json, _key(".voters", i, "commitment"));
        }
        assertEq(Merkle.computeRoot(leaves), EXPECTED_ROOT);
    }

    function test_pythonProofsVerifyOnChain() public view {
        string memory json = vm.readFile(PROOFS);
        uint256 count = vm.parseJsonUint(json, ".count");
        bytes32 root = vm.parseJsonBytes32(json, ".root");
        assertEq(root, EXPECTED_ROOT);
        for (uint256 i = 0; i < count; ++i) {
            bytes32 leaf = vm.parseJsonBytes32(json, _key(".proofs", i, "leaf"));
            uint256 proofLength = vm.parseJsonUint(json, _key(".proofs", i, "proof_length"));
            bytes32[] memory proof = new bytes32[](proofLength);
            for (uint256 j = 0; j < proofLength; ++j) {
                proof[j] = vm.parseJsonBytes32(
                    json, string.concat(".proofs[", vm.toString(i), "].proof[", vm.toString(j), "]")
                );
            }
            assertTrue(Merkle.verifyProof(root, leaf, proof), "proof failed for voter");
        }
    }
}
