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

contract TurnoutStatsTest is Test {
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
    ///   the window the setter tests use, since
    ///   `setRegisteredVoterCount` only runs before `votingStart`.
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

    /// @notice Cast one ballot for `choice` from voter `i` (0-2).
    function _cast(uint256 id, uint256 i, uint256 choice) internal {
        uint256[3] memory secrets = [uint256(0xB001), uint256(0xB002), uint256(0xB003)];
        voting.castVote(id, Identity.computeNullifier(secrets[i], id), choice, proofA, proofB, proofC);
    }

    /// @notice A future election with 3 declared voters, one ballot
    ///   cast for Red, and time warped to the voting window.
    function _createVotedElection() internal returns (uint256 id) {
        id = _createFutureElection();
        voting.setRegisteredVoterCount(id, 3);
        (,,,, uint256 start,,,,,) = voting.getElection(id);
        vm.warp(start);
        _cast(id, 0, 0);
    }

    function test_registeredVoterCountDefaultsToZero() public {
        uint256 id = _createFutureElection();
        assertEq(voting.registeredVoterCountOf(id), 0);
        (uint256 total, uint256 registered, uint256 bps) = voting.turnoutOf(id);
        assertEq(total, 0);
        assertEq(registered, 0);
        assertEq(bps, 0);
    }

    function test_setRegisteredVoterCountStoresAndEmits() public {
        uint256 id = _createFutureElection();
        vm.expectEmit(true, false, false, true);
        emit ZkVoting.RegisteredVoterCountUpdated(id, 3);
        voting.setRegisteredVoterCount(id, 3);
        assertEq(voting.registeredVoterCountOf(id), 3);
        // Clearing the declaration again is a legal pre-open change.
        voting.setRegisteredVoterCount(id, 0);
        assertEq(voting.registeredVoterCountOf(id), 0);
    }

    function test_turnoutBpsRoundsDown() public {
        uint256 id = _createVotedElection();
        // 1 of 3 voters: 10000 / 3 = 3333 bps (30.00% rounds down
        // from 33.33% — the stat never overstates turnout).
        (uint256 total, uint256 registered, uint256 bps) = voting.turnoutOf(id);
        assertEq(total, 1);
        assertEq(registered, 3);
        assertEq(bps, 3333);
    }

    function test_turnoutBpsReachesFull() public {
        uint256 id = _createVotedElection();
        _cast(id, 1, 1);
        _cast(id, 2, 0);
        (uint256 total,, uint256 bps) = voting.turnoutOf(id);
        assertEq(total, 3);
        assertEq(bps, 10000);
    }

    function test_turnoutBpsZeroWithoutDeclaration() public {
        uint256 id = _createFutureElection();
        (,,,, uint256 start,,,,,) = voting.getElection(id);
        vm.warp(start);
        _cast(id, 0, 0);
        // Ballots exist but no count was declared: the view reports
        // 0 bps instead of reverting, so dashboards listing
        // undeclared elections do not break.
        (uint256 total, uint256 registered, uint256 bps) = voting.turnoutOf(id);
        assertEq(total, 1);
        assertEq(registered, 0);
        assertEq(bps, 0);
    }

    function test_turnoutBpsOverrunsOnUnderstatedCount() public {
        uint256 id = _createFutureElection();
        voting.setRegisteredVoterCount(id, 1);
        (,,,, uint256 start,,,,,) = voting.getElection(id);
        vm.warp(start);
        _cast(id, 0, 0);
        _cast(id, 1, 1);
        // 2 ballots against a declared 1: 20000 bps. The overrun is
        // reported honestly, not capped at 10000 — it is the signal
        // that the declared count disagrees with the ballots.
        (uint256 total,, uint256 bps) = voting.turnoutOf(id);
        assertEq(total, 2);
        assertEq(bps, 20000);
    }

    function test_setRegisteredVoterCountRejectsAfterOpen() public {
        uint256 id = _createFutureElection();
        vm.warp(block.timestamp + 1 hours);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingAlreadyOpen.selector, id));
        voting.setRegisteredVoterCount(id, 3);
        assertEq(voting.registeredVoterCountOf(id), 0);
    }

    function test_setRegisteredVoterCountRejectsBadCalls() public {
        uint256 id = _createFutureElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.setRegisteredVoterCount(99, 3);
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.setRegisteredVoterCount(id, 3);
        // Cancelled elections cannot gain a declaration either.
        voting.cancelElection(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyCancelled.selector, id));
        voting.setRegisteredVoterCount(id, 3);
        // Nor can finalized ones.
        uint256 done = _createFutureElection();
        vm.warp(block.timestamp + 2 hours + 1);
        voting.finalize(done);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, done));
        voting.setRegisteredVoterCount(done, 3);
    }

    function test_turnoutViewsRejectUnknown() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.registeredVoterCountOf(99);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.turnoutOf(99);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.leaderOf(99);
    }

    function test_leaderOfEmptyElection() public {
        uint256 id = _createFutureElection();
        (uint256 leader, uint256 leaderVotes, uint256 runnerUp, uint256 margin) = voting.leaderOf(id);
        assertEq(leader, 0);
        assertEq(leaderVotes, 0);
        assertEq(runnerUp, 0);
        assertEq(margin, 0);
    }

    function test_leaderOfTracksLiveMargin() public {
        uint256 id = _createVotedElection();
        // Red 1, Blue 0: leader Red by 1.
        (uint256 leader, uint256 leaderVotes, uint256 runnerUp, uint256 margin) = voting.leaderOf(id);
        assertEq(leader, 0);
        assertEq(leaderVotes, 1);
        assertEq(runnerUp, 0);
        assertEq(margin, 1);
        // Blue ties it 1-1: leader stays Red (earliest), margin 0.
        _cast(id, 1, 1);
        (leader, leaderVotes, runnerUp, margin) = voting.leaderOf(id);
        assertEq(leader, 0);
        assertEq(leaderVotes, 1);
        assertEq(runnerUp, 1);
        assertEq(margin, 0);
        // Blue takes the lead 2-1.
        _cast(id, 2, 1);
        (leader, leaderVotes, runnerUp, margin) = voting.leaderOf(id);
        assertEq(leader, 1);
        assertEq(leaderVotes, 2);
        assertEq(runnerUp, 1);
        assertEq(margin, 1);
    }

    function test_cloneCopiesRegisteredVoterCount() public {
        uint256 source = _createFutureElection();
        voting.setRegisteredVoterCount(source, 3);
        // The clone's window opens in an hour, so its own count can
        // still be changed afterwards — a clone opening immediately
        // would freeze it at creation, like any open election.
        uint256 clone = voting.cloneElection(
            source, "Rerun", block.timestamp, block.timestamp + 1 hours, block.timestamp + 2 hours
        );
        assertEq(voting.registeredVoterCountOf(clone), 3);
        (uint256 total, uint256 registered, uint256 bps) = voting.turnoutOf(clone);
        assertEq(total, 0);
        assertEq(registered, 3);
        assertEq(bps, 0);
        // The clone's own count is independent afterwards.
        voting.setRegisteredVoterCount(clone, 0);
        assertEq(voting.registeredVoterCountOf(clone), 0);
        assertEq(voting.registeredVoterCountOf(source), 3);
    }

    function test_cloneWithoutRegisteredVoterCountStaysZero() public {
        uint256 source = _createFutureElection();
        uint256 clone =
            voting.cloneElection(source, "Rerun", block.timestamp, block.timestamp, block.timestamp + 1 hours);
        assertEq(voting.registeredVoterCountOf(clone), 0);
    }
}
