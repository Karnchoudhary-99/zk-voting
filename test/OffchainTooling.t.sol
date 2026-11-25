// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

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

    /// @notice A deployed voting contract, for the pure helpers that
    ///   need an instance to call (the attestation hash below).
    ZkVoting internal voting;

    function setUp() public {
        MockVerifier verifier = new MockVerifier();
        NullifierRegistry nullifiers = new NullifierRegistry();
        voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));
    }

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

    /// @notice The Python weighted leaf matches the contract's, for the
    ///   fixed first identity at weight 3 (pinned in
    ///   `tools/test_voter_tool.py` as `WEIGHTED_LEAF_1_W3`).
    function test_pythonWeightedLeafMatchesOnChain() public pure {
        bytes32 commitment = 0x6ea304d6a32f6c5aa6ecd3992a3222eed50c246383d57f3cb9ea039f5ce3ef10;
        bytes32 expected = 0xc17b516d6661df21ef9e0521f683be497e2abbcefaadd05915ae32aef316acbe;
        assertEq(Identity.computeWeightedLeaf(commitment, 3), expected);
    }

    /// @notice The Python bound (choice, weight) input matches the
    ///   contract's binding: keccak256(choice, weight) reduced modulo
    ///   the alt_bn128 scalar field (pinned in the pytest suite as
    ///   `BOUND_0_W3` / `BOUND_1_W2`).
    function test_pythonBoundChoiceWeightMatchesOnChain() public pure {
        uint256 scalarField = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
        uint256 bound03 = uint256(keccak256(abi.encode(uint256(0), uint256(3)))) % scalarField;
        assertEq(bound03, 2577630772108221013586040361252492008018693695147191812427360132165073972990);
        uint256 bound12 = uint256(keccak256(abi.encode(uint256(1), uint256(2)))) % scalarField;
        assertEq(bound12, 17856212038068422348937662473302114032147350344021172871924595963388108456668);
    }

    /// @notice The Python attestation hash matches the contract's, for
    ///   the export's shape (election 1, single mode, the seed-42
    ///   fixture root, tallies [2, 1], total 3, winner 0, quorum 0 —
    ///   the same result `ExportResultsTest` exports). Pinned in
    ///   `tools/test_voter_tool.py` as `ATTESTATION_HASH_1`.
    function test_pythonAttestationHashMatchesOnChain() public view {
        uint256[] memory tallies = new uint256[](2);
        tallies[0] = 2;
        tallies[1] = 1;
        bytes32 expected = 0x3dbe767f42eafa8befd816f71d9a0cb160a771596ccc712551ee6cc6fc2d3846;
        assertEq(voting.computeAttestationHash(1, 0, EXPECTED_ROOT, tallies, 3, 0, 0), expected);
    }

    /// @notice The Python ballot-chain head matches the contract's,
    ///   for the export's shape (election 1, the seed-42 fixture
    ///   voters, three ballots for choices 0, 1, 0 in cast order —
    ///   the same ballots `ExportResultsTest` exports). The head is
    ///   recomputed here from the pure helpers, step by step, and
    ///   must equal the value `tools/voter_tool.py ballot-chain`
    ///   prints for the same ballots — pinned in
    ///   `tools/test_voter_tool.py` as `CHAIN_HEAD_1`.
    function test_pythonBallotChainHeadMatchesOnChain() public view {
        string memory json = vm.readFile(VOTERS);
        bytes32[] memory nullifiers = new bytes32[](3);
        uint256[] memory choices = new uint256[](3);
        choices[0] = 0;
        choices[1] = 1;
        choices[2] = 0;
        for (uint256 i = 0; i < 3; ++i) {
            uint256 nullifierSecret = vm.parseJsonUint(json, _key(".voters", i, "nullifier_secret"));
            nullifiers[i] = Identity.computeNullifier(nullifierSecret, 1);
        }
        bytes32 head = voting.computeBallotChainGenesis(1);
        for (uint256 i = 0; i < 3; ++i) {
            head = voting.computeBallotChainStep(head, nullifiers[i], choices[i]);
        }
        assertEq(head, 0xb25a2bdd689f94d1343ef7b15b821789847799664e7474b2ff534b6177d15e9e);
    }
}
