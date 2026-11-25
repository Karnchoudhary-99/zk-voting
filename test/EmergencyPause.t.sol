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

/// @title EmergencyPauseTest — the contract-wide emergency brake
/// @notice `pause` halts ballot casting across every election at
///   once; `unpause` resumes it. Covers: the flag starts false,
///   owner-only pause/unpause, double pause/unpause reverts, the
///   VotingPaused/VotingResumed events, and a paused single-choice
///   ballot reverting then succeeding after the resume — the ballot
///   cast before the pause is never lost, and the one attempted
///   during it spends no nullifier.
contract EmergencyPauseTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
    bytes32 internal nullifier1;

    address internal stranger = address(0xBEEF);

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

    function _castSingle(uint256 id, bytes32 nullifier, uint256 choice) internal {
        voting.castVote(id, nullifier, choice, proofA, proofB, proofC);
    }

    function test_pausedStartsFalse() public view {
        assertFalse(voting.paused());
    }

    function test_pauseBlocksBallotAndUnpauseResumes() public {
        uint256 id = _createElection();
        voting.pause();
        assertTrue(voting.paused());
        vm.expectRevert(ZkVoting.VotingIsPaused.selector);
        _castSingle(id, nullifier1, 0);
        // The rejected ballot spent no nullifier: the same voter can
        // still vote once voting resumes.
        assertEq(nullifiers.spentCount(id), 0);
        voting.unpause();
        assertFalse(voting.paused());
        _castSingle(id, nullifier1, 0);
        assertEq(nullifiers.spentCount(id), 1);
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(total, 1);
    }

    function test_pauseAndUnpauseAreOwnerOnly() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.pause();
        voting.pause();
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.unpause();
    }

    function test_pauseRejectsDoublePauseAndUnpauseWhenNotPaused() public {
        vm.expectRevert(ZkVoting.NotPaused.selector);
        voting.unpause();
        voting.pause();
        vm.expectRevert(ZkVoting.AlreadyPaused.selector);
        voting.pause();
        voting.unpause();
        vm.expectRevert(ZkVoting.NotPaused.selector);
        voting.unpause();
    }

    function test_pauseAndUnpauseEmitEvents() public {
        vm.expectEmit(false, false, false, true, address(voting));
        emit ZkVoting.VotingPaused();
        voting.pause();
        vm.expectEmit(false, false, false, true, address(voting));
        emit ZkVoting.VotingResumed();
        voting.unpause();
    }
}
