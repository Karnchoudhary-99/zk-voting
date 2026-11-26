// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @notice Multi-winner tests: `topWinners` ranks the top-k choices
///   by tally in any voting mode, ties going to the earliest choice.
contract TopWinnersTest is Test {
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

    function test_topWinnersReturnsTopChoicesInRankOrder() public {
        uint256 id = _createApprovalElection();
        // Red 2 (voters 1, 3), Blue 1 (voter 2), Green 2 (voters 1, 2).
        voting.castApprovalVote(id, nullifier1, 5, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 6, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier3, 1, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 2);
        assertEq(winners.length, 2);
        assertEq(winners[0], 0);
        assertEq(winners[1], 2);
        assertEq(votes[0], 2);
        assertEq(votes[1], 2);
    }

    function test_topWinnersTopOneIsTheWinner() public {
        uint256 id = _createApprovalElection();
        voting.castApprovalVote(id, nullifier1, 5, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 6, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier3, 1, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 1);
        assertEq(winners[0], 0);
        assertEq(votes[0], 2);
        (,, uint256 winner,) = voting.results(id);
        assertEq(winners[0], winner);
    }

    function test_topWinnersFullRankingOrdersAllChoices() public {
        uint256 id = _createApprovalElection();
        voting.castApprovalVote(id, nullifier1, 5, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 6, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier3, 1, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 3);
        assertEq(winners[0], 0);
        assertEq(winners[1], 2);
        assertEq(winners[2], 1);
        assertEq(votes[0], 2);
        assertEq(votes[1], 2);
        assertEq(votes[2], 1);
    }

    function test_topWinnersTieBreakGoesToEarliestChoice() public {
        uint256 id = _createApprovalElection();
        // Every voter approves everything: a three-way tie at 3.
        voting.castApprovalVote(id, nullifier1, 7, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 7, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier3, 7, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 2);
        assertEq(winners[0], 0);
        assertEq(winners[1], 1);
        assertEq(votes[0], 3);
        assertEq(votes[1], 3);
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

    function _ranking(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory ranking) {
        ranking = new uint256[](3);
        ranking[0] = a;
        ranking[1] = b;
        ranking[2] = c;
    }

    /// @notice A fresh voting contract whose voter root is over
    ///   weighted leaves (voter 1 weight 3, voter 2 weight 2,
    ///   voter 3 weight 1), so weighted ballots can be cast without
    ///   disturbing the plain three-voter setup. Its first election
    ///   is id 1, so the shared nullifiers work unchanged.
    function _weightedVoting() internal returns (ZkVoting weightedVoting, bytes32 weightedRoot) {
        NullifierRegistry weightedNullifiers = new NullifierRegistry();
        weightedVoting = new ZkVoting(verifier, weightedNullifiers);
        weightedNullifiers.transferOwnership(address(weightedVoting));
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xA11CE, 0xB001), 3);
        leaves[1] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xB0B5, 0xB002), 2);
        leaves[2] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xCAFE, 0xB003), 1);
        weightedRoot = Merkle.computeRoot(leaves);
    }

    function test_topWinnersRanksBordaScoresInRankedElections() public {
        uint256 id = _createRankedElection();
        // Voter 1 ranks Green > Red > Blue (Green 2, Red 1, Blue 0);
        // voter 2 ranks Red > Blue > Green (Red 2, Blue 1, Green 0).
        // Borda tallies: Red 3, Blue 1, Green 2.
        voting.castRankedVote(id, nullifier1, _ranking(2, 0, 1), proofA, proofB, proofC);
        voting.castRankedVote(id, nullifier2, _ranking(0, 1, 2), proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 2);
        assertEq(winners[0], 0);
        assertEq(winners[1], 2);
        assertEq(votes[0], 3);
        assertEq(votes[1], 2);
    }

    function test_topWinnersRanksWeightedTalliesInWeightedElections() public {
        (ZkVoting weightedVoting, bytes32 weightedRoot) = _weightedVoting();
        uint256 id = weightedVoting.createWeightedElection(
            "Best Mars Rover",
            _choices3(),
            weightedRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        // Two light voters back Red (2 + 1 = 3); the heavy voter
        // backs Blue with weight 3 — a tie, so Red leads on order.
        weightedVoting.castWeightedVote(id, nullifier2, 0, 2, proofA, proofB, proofC);
        weightedVoting.castWeightedVote(id, nullifier3, 0, 1, proofA, proofB, proofC);
        weightedVoting.castWeightedVote(id, nullifier1, 1, 3, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = weightedVoting.topWinners(id, 2);
        assertEq(winners[0], 0);
        assertEq(winners[1], 1);
        assertEq(votes[0], 3);
        assertEq(votes[1], 3);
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

    function test_topWinnersRanksBallotsInSingleElections() public {
        uint256 id = _createSingleElection();
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
        voting.castVote(id, nullifier3, 0, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 2);
        assertEq(winners[0], 0);
        assertEq(winners[1], 1);
        assertEq(votes[0], 2);
        assertEq(votes[1], 1);
    }

    function test_topWinnersStillWorksAfterFinalization() public {
        uint256 id = _createSingleElection();
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
        voting.castVote(id, nullifier3, 0, proofA, proofB, proofC);
        (uint256[] memory beforeWinners, uint256[] memory beforeVotes) = voting.topWinners(id, 2);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 2);
        assertEq(winners[0], beforeWinners[0]);
        assertEq(winners[1], beforeWinners[1]);
        assertEq(votes[0], beforeVotes[0]);
        assertEq(votes[1], beforeVotes[1]);
        (,, uint256 winner, bool finalized) = voting.results(id);
        assertTrue(finalized);
        assertEq(winners[0], winner);
    }

    function test_topWinnersTopOneAlwaysMatchesLeaderOf() public {
        // Approval: Red 2, Blue 1, Green 2 — leader Red with 2, margin 0.
        uint256 approval = _createApprovalElection();
        voting.castApprovalVote(approval, nullifier1, 5, proofA, proofB, proofC);
        voting.castApprovalVote(approval, nullifier2, 6, proofA, proofB, proofC);
        voting.castApprovalVote(approval, nullifier3, 1, proofA, proofB, proofC);
        (uint256 approvalLeader, uint256 approvalVotes,,) = voting.leaderOf(approval);
        (uint256[] memory approvalWinners, uint256[] memory approvalTopVotes) = voting.topWinners(approval, 1);
        assertEq(approvalWinners[0], approvalLeader);
        assertEq(approvalTopVotes[0], approvalVotes);

        // Ranked: Borda tallies Red 3, Blue 1, Green 2 — leader Red.
        uint256 ranked = _createRankedElection();
        voting.castRankedVote(ranked, _nullifier(0xB001, ranked), _ranking(2, 0, 1), proofA, proofB, proofC);
        voting.castRankedVote(ranked, _nullifier(0xB002, ranked), _ranking(0, 1, 2), proofA, proofB, proofC);
        (uint256 rankedLeader, uint256 rankedVotes,,) = voting.leaderOf(ranked);
        (uint256[] memory rankedWinners, uint256[] memory rankedTopVotes) = voting.topWinners(ranked, 1);
        assertEq(rankedWinners[0], rankedLeader);
        assertEq(rankedTopVotes[0], rankedVotes);

        // Single: Red 2, Blue 1 — leader Red.
        uint256 single = _createSingleElection();
        voting.castVote(single, _nullifier(0xB001, single), 0, proofA, proofB, proofC);
        voting.castVote(single, _nullifier(0xB002, single), 1, proofA, proofB, proofC);
        (uint256 singleLeader, uint256 singleVotes,,) = voting.leaderOf(single);
        (uint256[] memory singleWinners, uint256[] memory singleTopVotes) = voting.topWinners(single, 1);
        assertEq(singleWinners[0], singleLeader);
        assertEq(singleTopVotes[0], singleVotes);
    }

    /// @notice Nullifier for a voter secret in an election other than 1.
    function _nullifier(uint256 nullifierSecret, uint256 electionId) internal pure returns (bytes32) {
        return Identity.computeNullifier(nullifierSecret, electionId);
    }

    function test_topWinnersRejectsZeroK() public {
        uint256 id = _createApprovalElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidTopK.selector, 0));
        voting.topWinners(id, 0);
    }

    function test_topWinnersRejectsKAboveChoiceCount() public {
        uint256 id = _createApprovalElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidTopK.selector, 4));
        voting.topWinners(id, 4);
    }

    function test_topWinnersRejectsUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.topWinners(99, 1);
    }

    function test_topWinnersOnEmptyElectionReturnsZeroVotesInOrder() public {
        uint256 id = _createApprovalElection();
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 3);
        assertEq(winners[0], 0);
        assertEq(winners[1], 1);
        assertEq(winners[2], 2);
        assertEq(votes[0], 0);
        assertEq(votes[1], 0);
        assertEq(votes[2], 0);
    }

    function test_topWinnersTieAtTheCutoffGoesToEarliestChoice() public {
        uint256 id = _createApprovalElection();
        // Red 2, Blue 1, Green 1 — the tie for the last seat goes to Blue.
        voting.castApprovalVote(id, nullifier1, 3, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier2, 1, proofA, proofB, proofC);
        voting.castApprovalVote(id, nullifier3, 4, proofA, proofB, proofC);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(id, 2);
        assertEq(winners[0], 0);
        assertEq(winners[1], 1);
        assertEq(votes[0], 2);
        assertEq(votes[1], 1);
    }
}
