// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @notice Ranked-voting tests: full-permutation ballots, Borda
///   scoring, mode pinning, and the packed-ranking proof input.
contract RankedVotingTest is Test {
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

    function _createRankedElection() internal returns (uint256) {
        return voting.createRankedElection(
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

    function _ranking(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory ranking) {
        ranking = new uint256[](3);
        ranking[0] = a;
        ranking[1] = b;
        ranking[2] = c;
    }

    function test_createRankedElectionPinsMode() public {
        uint256 id = _createRankedElection();
        assertEq(uint256(voting.electionMode(id)), uint256(ZkVoting.VotingMode.Ranked));
        uint256 single = _createSingleElection();
        assertEq(uint256(voting.electionMode(single)), uint256(ZkVoting.VotingMode.Single));
    }

    function test_castRankedVoteScoresBordaPoints() public {
        uint256 id = _createRankedElection();
        // Rank Green first, Red second, Blue last: Green 2, Red 1, Blue 0.
        voting.castRankedVote(id, nullifier1, _ranking(2, 0, 1), proofA, proofB, proofC);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(tallies[1], 0);
        assertEq(tallies[2], 2);
        assertEq(total, 1);
        assertEq(winner, 2);
        assertFalse(finalized);
        // The packed ranking (2 | 0<<4 | 1<<8 = 258) is the proof's
        // fourth public input.
        assertEq(verifier.lastChoice(), 258);
        assertTrue(nullifiers.isSpent(id, nullifier1));
    }

    function test_rankedTalliesAccumulateAcrossBallots() public {
        uint256 id = _createRankedElection();
        voting.castRankedVote(id, nullifier1, _ranking(2, 0, 1), proofA, proofB, proofC);
        voting.castRankedVote(id, nullifier2, _ranking(0, 1, 2), proofA, proofB, proofC);
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(tallies[0], 3);
        assertEq(tallies[1], 1);
        assertEq(tallies[2], 2);
        assertEq(total, 2);
        // Each 3-choice ballot hands out 2 + 1 + 0 = 3 Borda points.
        assertEq(tallies[0] + tallies[1] + tallies[2], 6);
    }

    function test_castRankedVoteRejectsShortRanking() public {
        uint256 id = _createRankedElection();
        uint256[] memory short = new uint256[](2);
        short[0] = 0;
        short[1] = 1;
        vm.expectRevert(ZkVoting.InvalidRanking.selector);
        voting.castRankedVote(id, nullifier1, short, proofA, proofB, proofC);
    }

    function test_castRankedVoteRejectsDuplicateChoice() public {
        uint256 id = _createRankedElection();
        vm.expectRevert(ZkVoting.InvalidRanking.selector);
        voting.castRankedVote(id, nullifier1, _ranking(0, 0, 1), proofA, proofB, proofC);
    }

    function test_castRankedVoteRejectsOutOfRangeChoice() public {
        uint256 id = _createRankedElection();
        vm.expectRevert(ZkVoting.InvalidRanking.selector);
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 3), proofA, proofB, proofC);
    }

    function test_castRankedVoteRejectsDoubleVote() public {
        uint256 id = _createRankedElection();
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 2), proofA, proofB, proofC);
        vm.expectRevert(abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, id, nullifier1));
        voting.castRankedVote(id, nullifier1, _ranking(2, 1, 0), proofA, proofB, proofC);
    }

    function test_castVoteRejectsRankedElection() public {
        uint256 id = _createRankedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
    }

    function test_castApprovalVoteRejectsRankedElection() public {
        uint256 id = _createRankedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castApprovalVote(id, nullifier1, 1, proofA, proofB, proofC);
    }

    function test_castRankedVoteRejectsSingleElection() public {
        uint256 id = _createSingleElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 2), proofA, proofB, proofC);
    }

    function test_rankedFinalizeWinnerIsHighestBordaScore() public {
        uint256 id = _createRankedElection();
        // Blue is nobody's first choice twice over, but scores the
        // most Borda points: Blue 4, Green 3, Red 2.
        voting.castRankedVote(id, nullifier1, _ranking(1, 2, 0), proofA, proofB, proofC);
        voting.castRankedVote(id, nullifier2, _ranking(2, 1, 0), proofA, proofB, proofC);
        voting.castRankedVote(id, nullifier3, _ranking(0, 1, 2), proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 2);
        assertEq(tallies[1], 4);
        assertEq(tallies[2], 3);
        assertEq(total, 3);
        assertEq(winner, 1);
        assertTrue(finalized);
    }

    function test_rankedBordaTieGoesToEarliestChoice() public {
        uint256 id = _createRankedElection();
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 2), proofA, proofB, proofC);
        voting.castRankedVote(id, nullifier2, _ranking(1, 0, 2), proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory tallies,, uint256 winner,) = voting.results(id);
        assertEq(tallies[0], 3);
        assertEq(tallies[1], 3);
        assertEq(tallies[2], 0);
        assertEq(winner, 0);
    }

    function test_rankedQuorumCountsBallotsNotPoints() public {
        uint256 id = voting.createRankedElection(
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
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 2), proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        // One ballot hands out 3 Borda points but is still one ballot.
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.QuorumNotMet.selector, id, 1, 2));
        voting.finalize(id);
    }

    function test_rankedBallotRejectedAfterWindow() public {
        uint256 id = _createRankedElection();
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingClosed.selector, id));
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 2), proofA, proofB, proofC);
    }

    function test_rankedBallotRejectedWhenCancelled() public {
        uint256 id = _createRankedElection();
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.castRankedVote(id, nullifier1, _ranking(0, 1, 2), proofA, proofB, proofC);
    }

    function test_rankedBallotEmitsPackedRanking() public {
        uint256 id = _createRankedElection();
        vm.expectEmit(true, true, false, true, address(voting));
        emit ZkVoting.BallotCast(id, nullifier1, 258);
        voting.castRankedVote(id, nullifier1, _ranking(2, 0, 1), proofA, proofB, proofC);
    }
}
