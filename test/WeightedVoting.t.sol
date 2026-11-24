// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @notice Weighted-voting tests: ballots counted at the voter's weight,
///   the choice-and-weight proof binding, and the tally semantics
///   (tallies are weighted sums; totalVotes still counts ballots).
contract WeightedVotingTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
    bytes32 internal nullifier1;
    bytes32 internal nullifier2;
    bytes32 internal nullifier3;

    /// @notice Voter 1's weight (the heavy voter).
    uint256 internal constant WEIGHT_1 = 3;
    /// @notice Voter 2's weight.
    uint256 internal constant WEIGHT_2 = 2;
    /// @notice Voter 3's weight.
    uint256 internal constant WEIGHT_3 = 1;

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

        // Weighted leaves: each commitment bound to its weight, so the
        // root is over keccak256(commitment, weight) leaves.
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xA11CE, 0xB001), WEIGHT_1);
        leaves[1] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xB0B5, 0xB002), WEIGHT_2);
        leaves[2] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xCAFE, 0xB003), WEIGHT_3);
        voterRoot = Merkle.computeRoot(leaves);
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

    function _createWeightedElection() internal returns (uint256) {
        return voting.createWeightedElection(
            "Best Mars Rover",
            _choices3(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
    }

    /// @notice Create a weighted election whose window opens in an hour,
    ///   so pre-open admin (notably setQuorum) can still run.
    function _createWeightedElectionOpeningLater() internal returns (uint256) {
        return voting.createWeightedElection(
            "Best Mars Rover",
            _choices3(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 1 days + 1 hours
        );
    }

    /// @notice The nullifier of a nullifier-secret for an election id.
    /// @dev Nullifiers are per (identity, election): a ballot in
    ///   election 2 must use the election-2 nullifier, not election 1's.
    function _nullifier(uint256 nullifierSecret, uint256 electionId) internal pure returns (bytes32) {
        return Identity.computeNullifier(nullifierSecret, electionId);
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

    function test_createWeightedElectionPinsMode() public {
        uint256 id = _createWeightedElection();
        assertEq(uint256(voting.electionMode(id)), uint256(ZkVoting.VotingMode.Weighted));
        uint256 single = _createSingleElection();
        assertEq(uint256(voting.electionMode(single)), uint256(ZkVoting.VotingMode.Single));
    }

    function test_castWeightedVoteTalliesByWeight() public {
        uint256 id = _createWeightedElection();
        // Voter 1 (weight 3) votes Red: tally 3, total 1 ballot.
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 3);
        assertEq(tallies[1], 0);
        assertEq(tallies[2], 0);
        assertEq(total, 1);
        assertEq(winner, 0);
        assertFalse(finalized);
        assertTrue(nullifiers.isSpent(id, nullifier1));
        // Voter 2 (weight 2) votes Blue, voter 3 (weight 1) votes Red.
        voting.castWeightedVote(id, nullifier2, 1, WEIGHT_2, proofA, proofB, proofC);
        voting.castWeightedVote(id, nullifier3, 0, WEIGHT_3, proofA, proofB, proofC);
        (tallies, total, winner, finalized) = voting.results(id);
        assertEq(tallies[0], 4);
        assertEq(tallies[1], 2);
        assertEq(tallies[2], 0);
        assertEq(total, 3);
        assertEq(winner, 0);
    }

    function test_weightedWinnerIsHighestWeightNotMostBallots() public {
        uint256 id = _createWeightedElection();
        // Two light voters back Red (2 + 1 = 3); the one heavy voter
        // backs Blue with weight 3 — a tie goes to the earliest choice.
        voting.castWeightedVote(id, nullifier2, 0, WEIGHT_2, proofA, proofB, proofC);
        voting.castWeightedVote(id, nullifier3, 0, WEIGHT_3, proofA, proofB, proofC);
        voting.castWeightedVote(id, nullifier1, 1, WEIGHT_1, proofA, proofB, proofC);
        (, uint256 total, uint256 winner,) = voting.results(id);
        assertEq(total, 3);
        assertEq(winner, 0);
        // Give the heavy voter one more unit of weight and Blue wins
        // outright despite having fewer ballots behind it.
        uint256 id2 = _createWeightedElection();
        voting.castWeightedVote(id2, _nullifier(0xB002, id2), 0, WEIGHT_2, proofA, proofB, proofC);
        voting.castWeightedVote(id2, _nullifier(0xB001, id2), 1, WEIGHT_1 + 1, proofA, proofB, proofC);
        (uint256[] memory tallies2,, uint256 winner2,) = voting.results(id2);
        assertEq(tallies2[0], 2);
        assertEq(tallies2[1], 4);
        assertEq(winner2, 1);
    }

    function test_weightedBallotCastEmitsBothEvents() public {
        uint256 id = _createWeightedElection();
        vm.expectEmit(true, true, false, true, address(voting));
        emit ZkVoting.BallotCast(id, nullifier1, 0);
        vm.expectEmit(true, true, false, true, address(voting));
        emit ZkVoting.WeightedBallotCast(id, nullifier1, 0, WEIGHT_1);
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_quorumCountsBallotsNotWeight() public {
        uint256 id = _createWeightedElectionOpeningLater();
        voting.setQuorum(id, 2);
        // One heavy ballot (weight 3) does not meet a quorum of 2
        // ballots: the bar counts voters who showed up, not weight.
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castWeightedVote(id, _nullifier(0xB001, id), 0, WEIGHT_1, proofA, proofB, proofC);
        assertFalse(voting.quorumMet(id));
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.QuorumNotMet.selector, id, 1, 2));
        voting.finalize(id);
        // A second ballot (any weight) meets the quorum.
        uint256 id2 = _createWeightedElectionOpeningLater();
        voting.setQuorum(id2, 2);
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castWeightedVote(id2, _nullifier(0xB001, id2), 0, WEIGHT_1, proofA, proofB, proofC);
        voting.castWeightedVote(id2, _nullifier(0xB002, id2), 1, WEIGHT_2, proofA, proofB, proofC);
        assertTrue(voting.quorumMet(id2));
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id2);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id2);
        assertEq(tallies[0], 3);
        assertEq(tallies[1], 2);
        assertEq(total, 2);
        assertEq(winner, 0);
        assertTrue(finalized);
    }

    function test_zeroWeightReverts() public {
        uint256 id = _createWeightedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ZeroWeight.selector, id));
        voting.castWeightedVote(id, nullifier1, 0, 0, proofA, proofB, proofC);
        // The nullifier was not spent: the same identity can still vote
        // with a real weight.
        assertFalse(nullifiers.isSpent(id, nullifier1));
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        (uint256[] memory tallies,,,) = voting.results(id);
        assertEq(tallies[0], WEIGHT_1);
    }

    function test_weightedVoteOnSingleElectionRevertsWrongMode() public {
        uint256 single = _createSingleElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, single));
        voting.castWeightedVote(single, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_singleVoteOnWeightedElectionRevertsWrongMode() public {
        uint256 id = _createWeightedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castApprovalVote(id, nullifier1, 1, proofA, proofB, proofC);
        uint256[] memory ranking = new uint256[](3);
        ranking[0] = 0;
        ranking[1] = 1;
        ranking[2] = 2;
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.castRankedVote(id, nullifier1, ranking, proofA, proofB, proofC);
    }

    function test_doubleWeightedVoteReverts() public {
        uint256 id = _createWeightedElection();
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        // Same identity, same election: the nullifier is already spent,
        // even for a different choice or weight.
        vm.expectRevert(
            abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, id, nullifier1)
        );
        voting.castWeightedVote(id, nullifier1, 1, WEIGHT_2, proofA, proofB, proofC);
    }

    function test_weightedVoteInvalidChoiceReverts() public {
        uint256 id = _createWeightedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidChoice.selector, 3));
        voting.castWeightedVote(id, nullifier1, 3, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_weightedVoteZeroNullifierReverts() public {
        uint256 id = _createWeightedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ZeroNullifier.selector));
        voting.castWeightedVote(id, bytes32(0), 0, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_weightedVoteBeforeWindowReverts() public {
        uint256 id = _createWeightedElectionOpeningLater();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingNotOpen.selector, id));
        voting.castWeightedVote(id, _nullifier(0xB001, id), 0, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_weightedVoteAfterWindowReverts() public {
        uint256 id = _createWeightedElection();
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingClosed.selector, id));
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_weightedVoteOnUnknownElectionReverts() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.castWeightedVote(99, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
    }

    function test_weightedVoteOnCancelledElectionReverts() public {
        uint256 id = _createWeightedElection();
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
    }

    /// @notice Order of the alt_bn128 scalar field (mirrors
    ///   `ZkVoting`'s internal constant): the bound (choice, weight)
    ///   input is a keccak hash reduced modulo this value.
    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @notice The bound fourth public input for a (choice, weight) pair.
    function _boundInput(uint256 choice, uint256 weight) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(choice, weight))) % SCALAR_FIELD;
    }

    function test_verifierReceivesBoundChoiceWeight() public {
        uint256 id = _createWeightedElection();
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        // The verifier saw the bound (choice, weight) pair as its
        // fourth public input — not the bare choice, not the weight.
        assertEq(verifier.lastChoice(), _boundInput(0, WEIGHT_1));
        assertEq(verifier.lastNullifier(), nullifier1);
        assertEq(verifier.lastElectionId(), id);
        // And the bound value is always a valid field element, which
        // the real Groth16 verifier requires of every public input.
        assertLt(verifier.lastChoice(), SCALAR_FIELD);
    }

    function test_sameChoiceDifferentWeightBindsDifferentInput() public {
        uint256 id = _createWeightedElection();
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        uint256 boundWeight3 = verifier.lastChoice();
        uint256 id2 = _createWeightedElection();
        voting.castWeightedVote(id2, _nullifier(0xB002, id2), 0, WEIGHT_2, proofA, proofB, proofC);
        // Same choice, different weight: the proof input differs, so a
        // proof made for weight 3 can never be replayed at weight 2.
        assertTrue(verifier.lastChoice() != boundWeight3);
        assertEq(verifier.lastChoice(), _boundInput(0, WEIGHT_2));
    }

    function test_rejectingVerifierRevertsInvalidProof() public {
        uint256 id = _createWeightedElection();
        verifier.setAccept(false);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidProof.selector, id));
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        // The rejected ballot spent nothing: the voter can retry once
        // the verifier accepts again.
        assertFalse(nullifiers.isSpent(id, nullifier1));
        verifier.setAccept(true);
        voting.castWeightedVote(id, nullifier1, 0, WEIGHT_1, proofA, proofB, proofC);
        (uint256[] memory tallies,,,) = voting.results(id);
        assertEq(tallies[0], WEIGHT_1);
    }
}
