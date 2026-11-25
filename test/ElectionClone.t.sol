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

contract ElectionCloneTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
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

    function _clone(uint256 sourceId) internal returns (uint256) {
        return voting.cloneElection(
            sourceId, "Best Mars Rover - rerun", block.timestamp, block.timestamp, block.timestamp + 1 days
        );
    }

    function test_cloneCopiesConfigAndStartsEmpty() public {
        uint256 source = voting.createElection(
            "Best Mars Rover",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 1 days
        );
        voting.setQuorum(source, 2);

        // One ballot in the source, so the clone must prove it does
        // not inherit votes: same voter, same choice, source tally 1.
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castVote(source, nullifier1, 0, proofA, proofB, proofC);
        (uint256[] memory sourceTallies, uint256 sourceTotal,,) = voting.results(source);
        assertEq(sourceTallies[0], 1);
        assertEq(sourceTotal, 1);

        uint256 clone = _clone(source);
        assertEq(clone, 2);
        assertEq(voting.electionCount(), 2);

        (
            string memory title,
            string[] memory choices,
            bytes32 root,,,,
            bool finalized,
            bool cancelled,
            uint256[] memory tallies,
            uint256 total
        ) = voting.getElection(clone);
        assertEq(title, "Best Mars Rover - rerun");
        assertEq(choices.length, 2);
        assertEq(choices[0], "Red Rover");
        assertEq(choices[1], "Blue Rover");
        assertEq(root, voterRoot);
        assertEq(address(voting.electionVerifier(clone)), address(verifier));
        assertEq(uint8(voting.electionMode(clone)), uint8(ZkVoting.VotingMode.Single));
        assertEq(voting.quorumOf(clone), 2);
        assertFalse(finalized);
        assertFalse(cancelled);
        assertEq(tallies[0], 0);
        assertEq(tallies[1], 0);
        assertEq(total, 0);
        assertEq(voting.ballotChainHeadOf(clone), voting.computeBallotChainGenesis(clone));
    }

    function test_clonePreservesModeForAllModes() public {
        uint256 approval = voting.createApprovalElection(
            "Approval",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        uint256 ranked = voting.createRankedElection(
            "Ranked",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        uint256 weighted = voting.createWeightedElection(
            "Weighted",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        assertEq(uint8(voting.electionMode(_clone(approval))), uint8(ZkVoting.VotingMode.Approval));
        assertEq(uint8(voting.electionMode(_clone(ranked))), uint8(ZkVoting.VotingMode.Ranked));
        assertEq(uint8(voting.electionMode(_clone(weighted))), uint8(ZkVoting.VotingMode.Weighted));
    }

    function test_clonePreservesCustomPinnedVerifier() public {
        MockVerifier verifierB = new MockVerifier();
        uint256 source = voting.createElection(
            "Custom verifier",
            _choices(),
            voterRoot,
            IVerifier(address(verifierB)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        assertEq(address(voting.electionVerifier(source)), address(verifierB));
        uint256 clone = _clone(source);
        assertEq(address(voting.electionVerifier(clone)), address(verifierB));
    }

    function test_cloneOfFinalizedAndCancelledSourcesIsAllowed() public {
        uint256 finalizedSource = _createElection();
        vm.warp(block.timestamp + 1 days + 1);
        voting.finalize(finalizedSource);
        uint256 cloneOfFinalized = _clone(finalizedSource);
        (,,,,,, bool cloneFinalized,,,) = voting.getElection(cloneOfFinalized);
        assertFalse(cloneFinalized);

        uint256 cancelledSource = _createElection();
        voting.cancelElection(cancelledSource);
        uint256 cloneOfCancelled = _clone(cancelledSource);
        (,,,,,,, bool cloneCancelled,,) = voting.getElection(cloneOfCancelled);
        assertFalse(cloneCancelled);
    }

    function test_cloneRejectsUnknownSource() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.cloneElection(99, "Ghost", block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_cloneRejectsNonOwner() public {
        uint256 source = _createElection();
        address stranger = address(0xBEEF);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        voting.cloneElection(source, "Stranger copy", block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_cloneRejectsInvalidWindow() public {
        uint256 source = _createElection();
        vm.expectRevert(ZkVoting.InvalidWindow.selector);
        voting.cloneElection(source, "Backwards", block.timestamp, block.timestamp + 1 days, block.timestamp);
    }

    function test_cloneEmitsElectionCloned() public {
        uint256 source = _createElection();
        vm.expectEmit(true, true, false, false, address(voting));
        emit ZkVoting.ElectionCloned(source, 2);
        _clone(source);
    }

    function test_voterCanVoteInSourceAndInClone() public {
        uint256 source = _createElection();
        uint256 clone = _clone(source);
        // Same identity, different election-scoped nullifiers: the
        // ballot in the source does not spend the clone's nullifier.
        voting.castVote(source, Identity.computeNullifier(0xB001, source), 0, proofA, proofB, proofC);
        voting.castVote(clone, Identity.computeNullifier(0xB001, clone), 1, proofA, proofB, proofC);
        (, uint256 sourceTotal,,) = voting.results(source);
        (, uint256 cloneTotal,,) = voting.results(clone);
        assertEq(sourceTotal, 1);
        assertEq(cloneTotal, 1);
    }

    function test_cloneWithoutQuorumKeepsZeroQuorum() public {
        uint256 source = _createElection();
        assertEq(voting.quorumOf(source), 0);
        uint256 clone = _clone(source);
        assertEq(voting.quorumOf(clone), 0);
        assertTrue(voting.quorumMet(clone));
    }
}
