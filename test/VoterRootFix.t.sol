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

/// @notice Tests for `setElectionVoterRoot`: correcting an election's
///   voter root before its voting window opens.
contract VoterRootFixTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
    bytes32 internal correctedRoot;
    bytes32 internal nullifier1;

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

        // The corrected set: the same three voters plus a late
        // registration that landed after the election was created.
        bytes32[] memory corrected = new bytes32[](4);
        corrected[0] = commitments[0];
        corrected[1] = commitments[1];
        corrected[2] = commitments[2];
        corrected[3] = Identity.computeCommitment(0xDEAD, 0xB004);
        correctedRoot = Merkle.computeRoot(corrected);
    }

    function _choices() internal pure returns (string[] memory choices) {
        choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
    }

    function _createFutureElection(bytes32 root) internal returns (uint256) {
        return voting.createElection(
            "Best Mars Rover",
            _choices(),
            root,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
    }

    function _createOpenElection() internal returns (uint256) {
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

    function _rootOf(uint256 id) internal view returns (bytes32) {
        (,, bytes32 root,,,,,,,) = voting.getElection(id);
        return root;
    }

    function test_fixRootBeforeOpenUpdatesRoot() public {
        uint256 id = _createFutureElection(voterRoot);
        vm.expectEmit(true, true, false, true);
        emit ZkVoting.ElectionVoterRootUpdated(id, correctedRoot);
        voting.setElectionVoterRoot(id, correctedRoot);
        assertEq(_rootOf(id), correctedRoot);
    }

    function test_ballotAfterFixVerifiesAgainstNewRoot() public {
        uint256 id = _createFutureElection(voterRoot);
        voting.setElectionVoterRoot(id, correctedRoot);
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        // The mock records the voter root the ballot was checked
        // against: it must be the corrected root, not the stale one.
        assertEq(verifier.lastVoterRoot(), correctedRoot);
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(total, 1);
        assertEq(tallies[0], 1);
    }

    function test_fixRootRejectsAfterOpen() public {
        uint256 id = _createOpenElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingAlreadyOpen.selector, id));
        voting.setElectionVoterRoot(id, correctedRoot);
        // The root is unchanged: ballots still verify against it.
        assertEq(_rootOf(id), voterRoot);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        assertEq(verifier.lastVoterRoot(), voterRoot);
    }

    function test_fixRootRejectsZeroRoot() public {
        uint256 id = _createFutureElection(voterRoot);
        vm.expectRevert(ZkVoting.ZeroVoterRoot.selector);
        voting.setElectionVoterRoot(id, bytes32(0));
        assertEq(_rootOf(id), voterRoot);
    }

    function test_fixRootRejectsBadCalls() public {
        uint256 id = _createFutureElection(voterRoot);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.setElectionVoterRoot(99, correctedRoot);
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.setElectionVoterRoot(id, correctedRoot);
        // Cancelled elections cannot be re-rooted either.
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.setElectionVoterRoot(id, correctedRoot);
    }

    function test_fixRootRejectsFinalizedElection() public {
        uint256 id = _createFutureElection(voterRoot);
        vm.warp(block.timestamp + 2 hours + 1);
        voting.finalize(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, id));
        voting.setElectionVoterRoot(id, correctedRoot);
    }

    function test_fixRootDoesNotAffectOtherElections() public {
        uint256 first = _createFutureElection(voterRoot);
        uint256 second = _createFutureElection(voterRoot);
        voting.setElectionVoterRoot(first, correctedRoot);
        assertEq(_rootOf(first), correctedRoot);
        assertEq(_rootOf(second), voterRoot);
    }

    function test_fixRootToSameRootIsAllowed() public {
        uint256 id = _createFutureElection(voterRoot);
        voting.setElectionVoterRoot(id, voterRoot);
        assertEq(_rootOf(id), voterRoot);
    }
}
