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
