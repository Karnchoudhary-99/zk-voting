// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {Ownable} from "../src/Ownable.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

contract ChallengeWindowTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;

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
    }

    function _choices() internal pure returns (string[] memory choices) {
        choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
    }

    /// @notice An election opening in an hour, closing two hours out —
    ///   the window the setter tests use, since `setChallengePeriod`
    ///   only runs before `votingStart`.
    function _createFutureElection() internal returns (uint256) {
        return voting.createElection(
            "Future",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
    }

    /// @notice A future election with a 1-day challenge period, one
    ///   ballot cast for Red, and time warped to `votingEnd + 1` —
    ///   inside the window, so `finalize` must still revert.
    function _createChallengedElection() internal returns (uint256 id, uint256 votingEnd) {
        id = _createFutureElection();
        voting.setChallengePeriod(id, 1 days);
        (,,,, uint256 start, uint256 end,,,,) = voting.getElection(id);
        votingEnd = end;
        vm.warp(start);
        bytes32 nullifier = Identity.computeNullifier(0xB001, id);
        voting.castVote(id, nullifier, 0, proofA, proofB, proofC);
        vm.warp(end + 1);
    }

    function test_challengePeriodDefaultsToZero() public {
        uint256 id = _createFutureElection();
        assertEq(voting.challengePeriodOf(id), 0);
        (,,,,, uint256 end,,,,) = voting.getElection(id);
        assertEq(voting.finalizeAt(id), end);
    }

    function test_setChallengePeriodStoresAndEmits() public {
        uint256 id = _createFutureElection();
        (,,,,, uint256 end,,,,) = voting.getElection(id);
        vm.expectEmit(true, false, false, true);
        emit ZkVoting.ChallengePeriodUpdated(id, 1 days);
        voting.setChallengePeriod(id, 1 days);
        assertEq(voting.challengePeriodOf(id), 1 days);
        assertEq(voting.finalizeAt(id), end + 1 days);
        // Clearing the delay again is a legal pre-open change.
        voting.setChallengePeriod(id, 0);
        assertEq(voting.challengePeriodOf(id), 0);
        assertEq(voting.finalizeAt(id), end);
    }

    function test_setChallengePeriodRejectsTooLong() public {
        uint256 id = _createFutureElection();
        // Cache the cap first: a contract call in the argument of the
        // guarded call would consume the `expectRevert` itself.
        uint256 maxPeriod = voting.MAX_CHALLENGE_PERIOD();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ChallengePeriodTooLong.selector, maxPeriod + 1));
        voting.setChallengePeriod(id, maxPeriod + 1);
        assertEq(voting.challengePeriodOf(id), 0);
        // Exactly the cap is legal.
        voting.setChallengePeriod(id, maxPeriod);
        assertEq(voting.challengePeriodOf(id), maxPeriod);
    }

    function test_setChallengePeriodRejectsAfterOpen() public {
        uint256 id = _createFutureElection();
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingAlreadyOpen.selector, id));
        voting.setChallengePeriod(id, 1 days);
        assertEq(voting.challengePeriodOf(id), 0);
    }

    function test_setChallengePeriodRejectsBadCalls() public {
        uint256 id = _createFutureElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.setChallengePeriod(99, 1 days);
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.setChallengePeriod(id, 1 days);
        // Cancelled elections cannot gain a challenge period either.
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyCancelled.selector, id));
        voting.setChallengePeriod(id, 1 days);
        // Nor can finalized ones.
        uint256 done = _createFutureElection();
        vm.warp(block.timestamp + 2 hours + 1);
        voting.finalize(done);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, done));
        voting.setChallengePeriod(done, 1 days);
    }

    function test_challengePeriodOfRejectsUnknown() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.challengePeriodOf(99);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.finalizeAt(99);
    }

    function test_finalizeRevertsDuringChallengeWindow() public {
        (uint256 id, uint256 votingEnd) = _createChallengedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ChallengeWindowOpen.selector, id, votingEnd + 1 days));
        voting.finalize(id);
        (,,, bool finalized) = voting.results(id);
        assertFalse(finalized);
    }

    function test_finalizeSucceedsAtChallengeEnd() public {
        (uint256 id, uint256 votingEnd) = _createChallengedElection();
        vm.warp(votingEnd + 1 days);
        voting.finalize(id);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(id);
        assertTrue(finalized);
        assertEq(total, 1);
        assertEq(tallies[0], 1);
        assertEq(winner, 0);
    }

    function test_finalizeBeforeVotingEndStillRevertsVotingNotEnded() public {
        uint256 id = _createFutureElection();
        voting.setChallengePeriod(id, 1 days);
        // One second before the window closes the challenge check has
        // not even been reached: the window check fires first.
        vm.warp(block.timestamp + 2 hours - 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingNotEnded.selector, id));
        voting.finalize(id);
    }

    function test_challengeWindowDoesNotBlockCancel() public {
        (uint256 id,) = _createChallengedElection();
        // The window is a cooling-off delay, not a lock-up: the
        // authority can still cancel a compromised election while
        // finalization waits.
        voting.cancelElection(id);
        (,,,,,, bool finalized, bool cancelled,,) = voting.getElection(id);
        assertFalse(finalized);
        assertTrue(cancelled);
    }

    function test_cloneCopiesChallengePeriod() public {
        uint256 source = _createFutureElection();
        voting.setQuorum(source, 2);
        voting.setChallengePeriod(source, 2 days);
        // The clone's window opens in an hour, so its own period can
        // still be changed afterwards — a clone opening immediately
        // would freeze it at creation, like any open election.
        uint256 clone = voting.cloneElection(
            source, "Rerun", block.timestamp, block.timestamp + 1 hours, block.timestamp + 2 hours
        );
        assertEq(voting.challengePeriodOf(clone), 2 days);
        (,,,,, uint256 end,,,,) = voting.getElection(clone);
        assertEq(voting.finalizeAt(clone), end + 2 days);
        // The clone's own period is independent afterwards.
        voting.setChallengePeriod(clone, 0);
        assertEq(voting.challengePeriodOf(clone), 0);
        assertEq(voting.challengePeriodOf(source), 2 days);
    }

    function test_cloneWithoutChallengePeriodStaysZero() public {
        uint256 source = _createFutureElection();
        uint256 clone =
            voting.cloneElection(source, "Rerun", block.timestamp, block.timestamp, block.timestamp + 1 hours);
        assertEq(voting.challengePeriodOf(clone), 0);
    }
}
