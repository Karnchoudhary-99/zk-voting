// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {Ownable} from "../src/Ownable.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title ResultsAttestationTest — the on-chain results anchor
/// @notice `attestResults` stores the hash of a finalized result so
///   anyone holding the exported result can check it against the
///   chain. Covers: attesting after finalize (hash matches the pure
///   helper over on-chain reads), one-shot re-attest revert,
///   pre-finalize and non-owner and unknown-election reverts,
///   unattested elections reading zero, approval-mode attestation
///   (the mode byte changes the hash), and the quorum binding (two
///   elections with identical tallies but different quorums hash
///   differently).
contract ResultsAttestationTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
    bytes32 internal nullifier1;
    bytes32 internal nullifier2;

    uint256[2] internal proofA = [uint256(1), uint256(2)];
    uint256[2][2] internal proofB = [
        [
            10857046999023057135944570762232829481370756359578518086990519993285655852781,
            11559732032986387107991004021392285783925812861821192530917403151452391805634
        ],
        [
            8495653923123431417604973247489272438418190587263600148770280649306958101930,
            4082367875863433681332203403145435568316851327593401208105741076214120093531
        ]
    ];
    uint256[2] internal proofC = [uint256(1), uint256(2)];

    function setUp() public {
        verifier = new MockVerifier();
        nullifiers = new NullifierRegistry();
        voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));

        bytes32[] memory commitments = new bytes32[](3);
        commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        voterRoot = Merkle.computeRoot(commitments);
        nullifier1 = Identity.computeNullifier(0xB001, 1);
        nullifier2 = Identity.computeNullifier(0xB002, 1);
    }

    function _choices() internal pure returns (string[] memory choices) {
        choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
    }

    function _createElection() internal returns (uint256) {
        return voting.createElection(
            "Best Mars Rover",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
    }

    /// @notice Run a two-ballot single-choice election to finalization
    ///   (voter 1 -> Red, voter 2 -> Blue, 1-1 tie, winner 0).
    function _finalizedElection() internal returns (uint256 id) {
        id = _createElection();
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
    }

    /// @notice The attestation hash recomputed from on-chain reads.
    /// @dev Split in two: holding both `results` and `getElection`
    ///   locals in one function overflows the EVM stack (the same
    ///   16-slot limit behind the `getElection` note in ZkVoting).
    function _expectedHash(uint256 id) internal view returns (bytes32) {
        (,, uint256 winner,) = voting.results(id);
        return _expectedHashWithWinner(id, winner);
    }

    function _expectedHashWithWinner(uint256 id, uint256 winner) internal view returns (bytes32) {
        uint8 mode = uint8(voting.electionMode(id));
        uint256 quorum = voting.quorumOf(id);
        bytes32 root;
        uint256[] memory tallies;
        uint256 total;
        {
            (,, bytes32 r,,,, bool finalized,, uint256[] memory t, uint256 tot) = voting.getElection(id);
            assertTrue(finalized);
            root = r;
            tallies = t;
            total = tot;
        }
        return voting.computeAttestationHash(id, mode, root, tallies, total, winner, quorum);
    }

    function test_attestStoresHashOfFinalizedResult() public {
        uint256 id = _finalizedElection();
        assertEq(voting.attestationOf(id), bytes32(0));
        voting.attestResults(id);
        assertEq(voting.attestationOf(id), _expectedHash(id));
    }

    function test_attestEmitsResultsAttested() public {
        uint256 id = _finalizedElection();
        vm.expectEmit(true, true, false, true, address(voting));
        emit ZkVoting.ResultsAttested(id, _expectedHash(id));
        voting.attestResults(id);
    }

    function test_attestRevertsWhenNotFinalized() public {
        uint256 id = _createElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.NotFinalized.selector, id));
        voting.attestResults(id);
    }

    function test_attestRevertsOnSecondCall() public {
        uint256 id = _finalizedElection();
        voting.attestResults(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ResultsAlreadyAttested.selector, id));
        voting.attestResults(id);
    }

    function test_attestRevertsForUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.attestResults(99);
    }

    function test_attestRevertsForNonOwner() public {
        uint256 id = _finalizedElection();
        address stranger = address(0xBEEF);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.attestResults(id);
    }

    function test_attestationOfUnknownElectionReverts() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.attestationOf(99);
    }

    function test_attestationOfUnattestedElectionIsZero() public {
        uint256 id = _createElection();
        assertEq(voting.attestationOf(id), bytes32(0));
    }

    function test_attestationHashChangesWithTallies() public {
        uint256 id = _finalizedElection();
        voting.attestResults(id);
        (,, uint256 winner,) = voting.results(id);
        uint256[] memory tampered = new uint256[](2);
        tampered[0] = 2;
        tampered[1] = 0;
        bytes32 tamperedHash = voting.computeAttestationHash(id, 0, voterRoot, tampered, 2, winner, 0);
        assertTrue(tamperedHash != voting.attestationOf(id), "tampered tallies must hash differently");
    }

    function test_attestationHashChangesWithMode() public {
        uint256 id = _finalizedElection();
        voting.attestResults(id);
        (,, uint256 winner,) = voting.results(id);
        uint256[] memory tallies = new uint256[](2);
        tallies[0] = 1;
        tallies[1] = 1;
        // Same election, same tallies — only the mode byte differs.
        bytes32 approvalHash = voting.computeAttestationHash(id, 1, voterRoot, tallies, 2, winner, 0);
        assertTrue(approvalHash != voting.attestationOf(id), "mode byte must change the hash");
    }

    function test_twoElectionsSameTalliesDifferentQuorumHashDifferently() public {
        // Election 1: no quorum, 1-1 tie. Election 2: quorum 2, same
        // ballots — identical tallies, different quorum, different hash.
        uint256 id1 = _finalizedElection();
        uint256 id2 = voting.createElection(
            "Best Mars Rover",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 days
        );
        voting.setQuorum(id2, 2);
        bytes32 nullifier1b = Identity.computeNullifier(0xB001, id2);
        bytes32 nullifier2b = Identity.computeNullifier(0xB002, id2);
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castVote(id2, nullifier1b, 0, proofA, proofB, proofC);
        voting.castVote(id2, nullifier2b, 1, proofA, proofB, proofC);
        vm.warp(block.timestamp + 2 days + 1);
        voting.finalize(id2);
        voting.attestResults(id1);
        voting.attestResults(id2);
        assertTrue(voting.attestationOf(id1) != voting.attestationOf(id2), "quorum must change the hash");
    }

    function test_approvalElectionAttestsWithApprovalMode() public {
        string[] memory approvalChoices = new string[](3);
        approvalChoices[0] = "Red Rover";
        approvalChoices[1] = "Blue Rover";
        approvalChoices[2] = "Green Rover";
        uint256 id = voting.createApprovalElection(
            "Best Mars Rover - approval",
            approvalChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        bytes32 approvalNullifier1 = Identity.computeNullifier(0xB001, id);
        bytes32 approvalNullifier2 = Identity.computeNullifier(0xB002, id);
        voting.castApprovalVote(id, approvalNullifier1, 5, proofA, proofB, proofC);
        voting.castApprovalVote(id, approvalNullifier2, 6, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        voting.attestResults(id);
        assertEq(voting.attestationOf(id), _expectedHash(id));
        assertEq(uint8(voting.electionMode(id)), 1);
    }
}
