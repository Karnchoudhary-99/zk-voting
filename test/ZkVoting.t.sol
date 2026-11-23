// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {Ownable} from "../src/Ownable.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

contract ZkVotingTest is Test {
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

    function _choices() internal pure returns (string[] memory choices) {
        choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
    }

    function _createElection() internal returns (uint256) {
        return voting.createElection("Best Mars Rover", _choices(), voterRoot, block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_createElectionStoresFields() public {
        uint256 id = _createElection();
        assertEq(id, 1);
        assertEq(voting.electionCount(), 1);
        (string memory title, string[] memory choices, bytes32 root,,,, bool finalized, bool cancelled, uint256[] memory tallies, uint256 total) =
            voting.getElection(id);
        assertEq(title, "Best Mars Rover");
        assertEq(choices.length, 2);
        assertEq(choices[0], "Red Rover");
        assertEq(root, voterRoot);
        assertFalse(finalized);
        assertFalse(cancelled);
        assertEq(tallies.length, 2);
        assertEq(total, 0);
    }

    function test_createElectionRejectsTooFewChoices() public {
        string[] memory one = new string[](1);
        one[0] = "Only";
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidChoiceCount.selector, 1));
        voting.createElection("Bad", one, voterRoot, block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_createElectionRejectsTooManyChoices() public {
        string[] memory many = new string[](17);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidChoiceCount.selector, 17));
        voting.createElection("Bad", many, voterRoot, block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_createElectionRejectsZeroRoot() public {
        vm.expectRevert(ZkVoting.ZeroVoterRoot.selector);
        voting.createElection("Bad", _choices(), bytes32(0), block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_createElectionRejectsBadWindow() public {
        vm.expectRevert(ZkVoting.InvalidWindow.selector);
        voting.createElection(
            "Bad", _choices(), voterRoot, block.timestamp + 1 hours, block.timestamp, block.timestamp + 1 days
        );
        vm.expectRevert(ZkVoting.InvalidWindow.selector);
        voting.createElection("Bad", _choices(), voterRoot, block.timestamp, block.timestamp + 1 days, block.timestamp + 1 days);
        vm.expectRevert(ZkVoting.InvalidWindow.selector);
        voting.createElection("Bad", _choices(), voterRoot, block.timestamp, block.timestamp, block.timestamp);
    }

    function test_createElectionRejectsNonOwner() public {
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.createElection("Bad", _choices(), voterRoot, block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_castVoteTalliesAndSpendsNullifier() public {
        uint256 id = _createElection();
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        assertTrue(nullifiers.isSpent(id, nullifier1));
        assertEq(verifier.lastNullifier(), nullifier1);
        assertEq(verifier.lastElectionId(), id);
        assertEq(verifier.lastChoice(), 0);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(tallies[1], 0);
        assertEq(total, 1);
        assertEq(winner, 0);
        assertFalse(finalized);
    }

    function test_castVoteRejectsDoubleVote() public {
        uint256 id = _createElection();
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        vm.expectRevert(abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, id, nullifier1));
        voting.castVote(id, nullifier1, 1, proofA, proofB, proofC);
    }

    function test_castVoteRejectsInvalidProof() public {
        uint256 id = _createElection();
        verifier.setAccept(false);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidProof.selector, id));
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        assertFalse(nullifiers.isSpent(id, nullifier1));
    }

    function test_castVoteRejectsBeforeWindow() public {
        uint256 id = voting.createElection(
            "Future", _choices(), voterRoot, block.timestamp, block.timestamp + 1 hours, block.timestamp + 2 hours
        );
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingNotOpen.selector, id));
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
    }

    function test_castVoteRejectsAfterWindow() public {
        uint256 id = _createElection();
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingClosed.selector, id));
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
    }

    function test_castVoteRejectsInvalidChoice() public {
        uint256 id = _createElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidChoice.selector, 2));
        voting.castVote(id, nullifier1, 2, proofA, proofB, proofC);
    }

    function test_castVoteRejectsZeroNullifier() public {
        uint256 id = _createElection();
        vm.expectRevert(ZkVoting.ZeroNullifier.selector);
        voting.castVote(id, bytes32(0), 0, proofA, proofB, proofC);
    }

    function test_castVoteRejectsUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.castVote(99, nullifier1, 0, proofA, proofB, proofC);
    }

    function test_finalizePicksWinner() public {
        uint256 id = _createElection();
        voting.castVote(id, nullifier1, 1, proofA, proofB, proofC);
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
        voting.castVote(id, nullifier3, 0, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(tallies[1], 2);
        assertEq(total, 3);
        assertEq(winner, 1);
        assertTrue(finalized);
    }

    function test_finalizeTiesGoToEarliestChoice() public {
        uint256 id = _createElection();
        voting.castVote(id, nullifier1, 1, proofA, proofB, proofC);
        voting.castVote(id, nullifier2, 0, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (,, uint256 winner,) = voting.results(id);
        assertEq(winner, 0);
    }

    function test_finalizeRejectsBeforeEnd() public {
        uint256 id = _createElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingNotEnded.selector, id));
        voting.finalize(id);
    }

    function test_finalizeRejectsSecondFinalize() public {
        uint256 id = _createElection();
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, id));
        voting.finalize(id);
    }

    function test_finalizeRejectsNonOwner() public {
        uint256 id = _createElection();
        vm.warp(block.timestamp + 1 days + 1);
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.finalize(id);
    }

    function test_setVerifierSwapsVerifier() public {
        MockVerifier replacement = new MockVerifier();
        voting.setVerifier(replacement);
        assertEq(address(voting.verifier()), address(replacement));
    }

    function test_setVerifierRejectsZeroAddress() public {
        vm.expectRevert(Ownable.ZeroAddress.selector);
        voting.setVerifier(MockVerifier(address(0)));
    }

    function test_cancelElectionBlocksVotesAndFinalize() public {
        uint256 id = _createElection();
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        voting.cancelElection(id);
        (,,,,,,, bool cancelled,,) = voting.getElection(id);
        assertTrue(cancelled);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 days + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.finalize(id);
        // The ballot cast before the cancel stays in the tally for the record.
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(total, 1);
    }

    function test_cancelElectionRejectsDoubleCancelAndFinalized() public {
        uint256 id = _createElection();
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyCancelled.selector, id));
        voting.cancelElection(id);
        uint256 id2 = _createElection();
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id2);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, id2));
        voting.cancelElection(id2);
    }

    function test_cancelElectionRejectsNonOwnerAndUnknown() public {
        uint256 id = _createElection();
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.cancelElection(99);
    }

    function test_extendVotingWindowMovesEndLater() public {
        uint256 id = _createElection();
        uint256 newEnd = block.timestamp + 3 days;
        vm.expectEmit(true, false, false, true);
        emit ZkVoting.VotingWindowExtended(id, newEnd);
        voting.extendVotingWindow(id, newEnd);
        (,,,,, uint256 votingEnd,,,,) = voting.getElection(id);
        assertEq(votingEnd, newEnd);
        // Votes still accepted in the extended window.
        vm.warp(block.timestamp + 1 days + 1);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingNotEnded.selector, id));
        voting.finalize(id);
    }

    function test_extendVotingWindowRejectsBackwardOrClosed() public {
        uint256 id = _createElection();
        uint256 end = block.timestamp + 1 days;
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidExtension.selector, id));
        voting.extendVotingWindow(id, end);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidExtension.selector, id));
        voting.extendVotingWindow(id, end - 1);
        vm.warp(end + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidExtension.selector, id));
        voting.extendVotingWindow(id, end + 1 days);
    }

    function test_extendVotingWindowRejectsFinalizedOrCancelled() public {
        uint256 id = _createElection();
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionIsCancelled.selector, id));
        voting.extendVotingWindow(id, block.timestamp + 5 days);
        uint256 id2 = _createElection();
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id2);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, id2));
        voting.extendVotingWindow(id2, block.timestamp + 5 days);
    }

    function test_sameNullifierSpendsIndependentlyPerElection() public {
        uint256 first = _createElection();
        uint256 second = _createElection();
        // The exact same nullifier value votes in both elections: the
        // registry is keyed by (electionId, nullifier), so spending it
        // in one never marks it spent in the other.
        voting.castVote(first, nullifier1, 0, proofA, proofB, proofC);
        voting.castVote(second, nullifier1, 1, proofA, proofB, proofC);
        (uint256[] memory tallies1, uint256 total1,,) = voting.results(first);
        (uint256[] memory tallies2, uint256 total2,,) = voting.results(second);
        assertEq(total1, 1);
        assertEq(tallies1[0], 1);
        assertEq(total2, 1);
        assertEq(tallies2[1], 1);
        // But a second ballot with it in the SAME election still reverts.
        vm.expectRevert(
            abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, first, nullifier1)
        );
        voting.castVote(first, nullifier1, 1, proofA, proofB, proofC);
    }

    function test_finalizeWithZeroVotesPicksFirstChoice() public {
        uint256 id = _createElection();
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(id);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertEq(total, 0);
        assertEq(tallies[0], 0);
        assertEq(winner, 0);
        assertTrue(finalized);
    }

    function test_createElectionAllowsDeadlineEqualToStart() public {
        uint256 id = voting.createElection(
            "Boundary", _choices(), voterRoot, block.timestamp, block.timestamp, block.timestamp + 1 days
        );
        assertEq(id, 1);
    }

    function test_readsOnUnknownElectionRevert() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.getElection(99);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.results(99);
    }
}
