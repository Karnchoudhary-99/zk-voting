// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @notice Approval-voting tests: bitmask ballots, mode pinning, and
///   the tally semantics (tallies can sum to more than totalVotes).
contract ApprovalVotingTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
    bytes32 internal nullifier1;
    bytes32 internal nullifier2;
    bytes32 internal nullifier3;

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
        nullifier3 = Identity.computeNullifier(0xB003, 1);
    }

    function _choices3() internal pure returns (string[] memory choices) {
        choices = new string[](3);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
        choices[2] = "Green Rover";
    }

    function _createApprovalElection() internal returns (uint256) {
        return voting.createApprovalElection(
            "Best Mars Rover",
            _choices3(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
    }

    function _createSingleElection() internal returns (uint256) {
        return voting.createElection(
            "Best Mars Rover",
            _choices3(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
    }

    function test_createApprovalElectionPinsMode() public {
        uint256 id = _createApprovalElection();
        assertEq(uint256(voting.electionMode(id)), uint256(ZkVoting.VotingMode.Approval));
        uint256 single = _createSingleElection();
        assertEq(uint256(voting.electionMode(single)), uint256(ZkVoting.VotingMode.Single));
    }

    function test_electionModeRejectsUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.electionMode(99);
    }

    function test_castApprovalVoteTalliesEachApprovedChoice() public {
        uint256 id = _createApprovalElection();
        // Approve Red + Green (bits 0 and 2).
        voting.castApprovalVote(id, nullifier1, 5, proofA, proofB, proofC);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(tallies[1], 0);
        assertEq(tallies[2], 1);
        assertEq(total, 1);
        assertEq(winner, 0);
        assertFalse(finalized);
        // The bitmask is the proof's fourth public input.
        assertEq(verifier.lastChoice(), 5);
        assertTrue(nullifiers.isSpent(id, nullifier1));
    }

    function test_approvalTalliesCanExceedTotalVotes() public {
        uint256 id = _createApprovalElection();
        voting.castApprovalVote(id, nullifier1, 7, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 3, proofA, proofB, proofC);
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(tallies[0], 2);
        assertEq(tallies[1], 2);
        assertEq(tallies[2], 1);
        assertEq(total, 2);
        assertEq(tallies[0] + tallies[1] + tallies[2], 5);
    }

    function test_castApprovalVoteRejectsEmptyApprovals() public {
        uint256 id = _createApprovalElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidApprovals.selector, 0));
        voting.castApprovalVote(id, nullifier1, 0, proofA, proofB, proofC);
    }

    function test_castApprovalVoteRejectsOutOfRangeBit() public {
        uint256 id = _createApprovalElection();
        // 3 choices: bit 3 is out of range.
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidApprovals.selector, 8));
        voting.castApprovalVote(id, nullifier1, 8, proofA, proofB, proofC);
    }

    function test_castApprovalVoteRejectsDoubleVote() public {
        uint256 id = _createApprovalElection();
        voting.castApprovalVote(id, nullifier1, 1, proofA, proofB, proofC);
        vm.expectRevert(abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, id, nullifier1));
        voting.castApprovalVote(id, nullifier1, 2, proofA, proofB, proofC);
    }

    function test_castVoteRejectsApprovalElection() public {
        uint256 id = _createApprovalElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
    }

    function test_castApprovalVoteRejectsSingleElection() public {
        uint256 id = _createSingleElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castApprovalVote(id, nullifier1, 1, proofA, proofB, proofC);
    }

    function test_approvalFinalizeWinnerIsMostApprovals() public {
        uint256 id = _createApprovalElection();
        voting.castApprovalVote(id, nullifier1, 5, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 2, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier3, 6, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(tallies[1], 2);
        assertEq(tallies[2], 2);
        assertEq(total, 3);
        // Tie between Blue (1) and Green (2) goes to the earliest.
        assertEq(winner, 1);
        assertTrue(finalized);
    }

    function test_approvalQuorumCountsBallotsNotApprovals() public {
        uint256 id = voting.createApprovalElection(
            "Future",
            _choices3(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        voting.setQuorum(id, 2);
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castApprovalVote(id, nullifier1, 7, proofA, proofB, proofC);
        // One ballot with three approvals is still one ballot, so the
        // quorum is short — recover by extending the window, as the
        // runbook prescribes, and collecting a second ballot.
        voting.extendVotingWindow(id, block.timestamp + 1 days);
        voting.castApprovalVote(id, nullifier2, 1, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory tallies, uint256 total,, bool finalized) = voting.results(id);
        assertEq(tallies[0], 2);
        assertEq(tallies[1], 1);
        assertEq(tallies[2], 1);
        assertEq(total, 2);
        assertTrue(finalized);
    }

    function test_approvalFinalizeRejectsBelowQuorum() public {
        uint256 id = voting.createApprovalElection(
            "Future",
            _choices3(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        voting.setQuorum(id, 2);
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castApprovalVote(id, nullifier1, 7, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        // One ballot with three approvals is still one ballot.
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.QuorumNotMet.selector, id, 1, 2));
        voting.finalize(id);
    }

    function test_approvalBallotRejectedAfterWindow() public {
        uint256 id = _createApprovalElection();
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingClosed.selector, id));
        voting.castApprovalVote(id, nullifier1, 1, proofA, proofB, proofC);
    }

    function test_approvalBallotRejectedWhenCancelled() public {
        uint256 id = _createApprovalElection();
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.castApprovalVote(id, nullifier1, 1, proofA, proofB, proofC);
    }

    function test_approvalBallotEmitsBitmask() public {
        uint256 id = _createApprovalElection();
        vm.expectEmit(true, true, false, true, address(voting));
        emit ZkVoting.BallotCast(id, nullifier1, 5);
        voting.castApprovalVote(id, nullifier1, 5, proofA, proofB, proofC);
    }
}
