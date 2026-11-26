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

contract DelegationTest is Test {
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

    /// @notice First args of `Identity.computeCommitment` per voter.
    uint256[4] internal salts = [uint256(0xA11CE), uint256(0xB0B5), uint256(0xCAFE), uint256(0xD00D)];
    /// @notice Nullifier secrets per voter (also the second arg of `computeCommitment`).
    uint256[4] internal secrets = [uint256(0xB001), uint256(0xB002), uint256(0xB003), uint256(0xB004)];

    function setUp() public {
        verifier = new MockVerifier();
        nullifiers = new NullifierRegistry();
        voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));

        bytes32[] memory commitments = new bytes32[](4);
        for (uint256 i = 0; i < 4; ++i) {
            commitments[i] = Identity.computeCommitment(salts[i], secrets[i]);
        }
        voterRoot = Merkle.computeRoot(commitments);
    }

    function _choices() internal pure returns (string[] memory choices) {
        choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
    }

    function _commitment(uint256 i) internal view returns (bytes32) {
        return Identity.computeCommitment(salts[i], secrets[i]);
    }

    function _nullifier(uint256 i, uint256 id) internal view returns (bytes32) {
        return Identity.computeNullifier(secrets[i], id);
    }

    /// @notice An election opening in an hour, closing two hours out.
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

    /// @notice An approval election over the same voters (delegation is single-mode only).
    function _createApprovalElection() internal returns (uint256) {
        return voting.createApprovalElection(
            "Future Approval",
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
    }

    /// @notice Warp into the voting window of `id` and return it.
    function _open(uint256 id) internal returns (uint256) {
        (,,,, uint256 start,,,,,) = voting.getElection(id);
        vm.warp(start);
        return id;
    }

    function _delegate(uint256 id, uint256 i, bytes32 delegateCommitment) internal {
        voting.delegateVote(id, _nullifier(i, id), delegateCommitment, proofA, proofB, proofC);
    }

    function _cast(uint256 id, uint256 i, uint256 choice) internal {
        voting.castVote(id, _nullifier(i, id), choice, proofA, proofB, proofC);
    }

    function test_delegateVoteRecordsDelegation() public {
        uint256 id = _createFutureElection();
        assertEq(voting.delegationOf(id, _nullifier(1, id)), bytes32(0));
        assertFalse(voting.delegationRedeemed(id, _nullifier(1, id)));
        _delegate(id, 1, _commitment(0));
        assertEq(voting.delegationOf(id, _nullifier(1, id)), _commitment(0));
        assertFalse(voting.delegationRedeemed(id, _nullifier(1, id)));
    }

    function test_delegateVoteRejectsZeroDelegate() public {
        uint256 id = _createFutureElection();
        vm.expectRevert(ZkVoting.InvalidDelegate.selector);
        voting.delegateVote(id, _nullifier(1, id), bytes32(0), proofA, proofB, proofC);
    }

    function test_delegateVoteRejectsZeroNullifier() public {
        uint256 id = _createFutureElection();
        vm.expectRevert(ZkVoting.ZeroNullifier.selector);
        voting.delegateVote(id, bytes32(0), _commitment(0), proofA, proofB, proofC);
    }

    function test_delegateVoteRejectsDoubleDelegation() public {
        uint256 id = _createFutureElection();
        _delegate(id, 1, _commitment(0));
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyDelegated.selector, id, _nullifier(1, id)));
        _delegate(id, 1, _commitment(2));
    }

    function test_delegateVoteRejectsSpentNullifier() public {
        uint256 id = _open(_createFutureElection());
        _cast(id, 1, 0);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.BallotAlreadyCast.selector, id, _nullifier(1, id)));
        _delegate(id, 1, _commitment(0));
    }

    function test_delegateVoteRejectsBadProof() public {
        uint256 id = _createFutureElection();
        verifier.setAccept(false);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidProof.selector, id));
        _delegate(id, 1, _commitment(0));
    }

    function test_delegateVoteRejectsWrongMode() public {
        uint256 id = _createApprovalElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        _delegate(id, 1, _commitment(0));
    }

    function test_delegateVoteRejectsAfterVotingEnds() public {
        uint256 id = _createFutureElection();
        (,,,,, uint256 end,,,,) = voting.getElection(id);
        vm.warp(end + 1);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VotingClosed.selector, id));
        _delegate(id, 1, _commitment(0));
    }

    function test_delegateVoteRejectsWhilePaused() public {
        uint256 id = _createFutureElection();
        voting.pause();
        vm.expectRevert(ZkVoting.VotingIsPaused.selector);
        _delegate(id, 1, _commitment(0));
    }

    function test_delegateVoteRejectsUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.delegateVote(99, _nullifier(1, 99), _commitment(0), proofA, proofB, proofC);
    }

    function test_delegatedVoterCannotVoteDirectlyUntilRevoke() public {
        uint256 id = _open(_createFutureElection());
        _delegate(id, 1, _commitment(0));
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.VoteIsDelegated.selector, id));
        _cast(id, 1, 0);
        voting.revokeDelegation(id, _nullifier(1, id), proofA, proofB, proofC);
        assertEq(voting.delegationOf(id, _nullifier(1, id)), bytes32(0));
        _cast(id, 1, 0);
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(tallies[0], 1);
        assertEq(total, 1);
    }

    function test_revokeDelegationRejectsMissingAndBadProof() public {
        uint256 id = _createFutureElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.NoDelegation.selector, id, _nullifier(1, id)));
        voting.revokeDelegation(id, _nullifier(1, id), proofA, proofB, proofC);
        _delegate(id, 1, _commitment(0));
        verifier.setAccept(false);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidProof.selector, id));
        voting.revokeDelegation(id, _nullifier(1, id), proofA, proofB, proofC);
    }

    function test_revokeDelegationWorksWhilePaused() public {
        uint256 id = _createFutureElection();
        _delegate(id, 1, _commitment(0));
        voting.pause();
        voting.revokeDelegation(id, _nullifier(1, id), proofA, proofB, proofC);
        assertEq(voting.delegationOf(id, _nullifier(1, id)), bytes32(0));
    }

    function test_castDelegatedVoteCountsDelegatePlusDelegators() public {
        uint256 id = _open(_createFutureElection());
        // Voters 1 and 2 lend their votes to voter 0.
        _delegate(id, 1, _commitment(0));
        _delegate(id, 2, _commitment(0));

        bytes32[] memory delegators = new bytes32[](2);
        delegators[0] = _nullifier(1, id);
        delegators[1] = _nullifier(2, id);
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), delegators, 0, proofA, proofB, proofC);

        assertTrue(voting.delegationRedeemed(id, _nullifier(1, id)));
        assertTrue(voting.delegationRedeemed(id, _nullifier(2, id)));
        // The delegation records survive redemption as the audit trail.
        assertEq(voting.delegationOf(id, _nullifier(1, id)), _commitment(0));

        // Voter 3 votes Blue directly: final tally Red 3, Blue 1.
        _cast(id, 3, 1);
        (uint256[] memory tallies, uint256 total, uint256 winner,) = voting.results(id);
        assertEq(tallies[0], 3);
        assertEq(tallies[1], 1);
        assertEq(total, 4);
        assertEq(winner, 0);
        assertEq(nullifiers.spentCount(id), 4);

        // The ballot chain steps each delegated ballot on its counted
        // choice, in cast order: delegate Red, delegator Red, delegator
        // Red, then voter 3 Blue.
        bytes32 head = voting.computeBallotChainGenesis(id);
        head = voting.computeBallotChainStep(head, _nullifier(0, id), 0);
        head = voting.computeBallotChainStep(head, _nullifier(1, id), 0);
        head = voting.computeBallotChainStep(head, _nullifier(2, id), 0);
        head = voting.computeBallotChainStep(head, _nullifier(3, id), 1);
        assertEq(voting.ballotChainHeadOf(id), head);
    }

    function test_castDelegatedVoteRejectsWrongDelegate() public {
        uint256 id = _open(_createFutureElection());
        _delegate(id, 1, _commitment(0));
        bytes32[] memory delegators = new bytes32[](1);
        delegators[0] = _nullifier(1, id);
        // The caller claims to be voter 2, but the delegation points at voter 0.
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongDelegate.selector, id, _nullifier(1, id)));
        voting.castDelegatedVote(id, _nullifier(2, id), _commitment(2), delegators, 0, proofA, proofB, proofC);
    }

    function test_castDelegatedVoteRejectsDuplicateDelegator() public {
        uint256 id = _open(_createFutureElection());
        _delegate(id, 1, _commitment(0));
        bytes32[] memory delegators = new bytes32[](2);
        delegators[0] = _nullifier(1, id);
        delegators[1] = _nullifier(1, id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.DelegationRedeemed.selector, id, _nullifier(1, id)));
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), delegators, 0, proofA, proofB, proofC);
    }

    function test_castDelegatedVoteRejectsSelfDelegation() public {
        uint256 id = _open(_createFutureElection());
        // Voter 0 delegates to their own commitment, then tries to
        // redeem their own vote on top of their own ballot.
        _delegate(id, 0, _commitment(0));
        bytes32[] memory delegators = new bytes32[](1);
        delegators[0] = _nullifier(0, id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.SelfDelegation.selector, id));
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), delegators, 0, proofA, proofB, proofC);
    }

    function test_castDelegatedVoteRejectsEmptyAndOversizedLists() public {
        uint256 id = _open(_createFutureElection());
        _delegate(id, 1, _commitment(0));
        bytes32[] memory empty = new bytes32[](0);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.TooManyDelegatedBallots.selector, 0));
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), empty, 0, proofA, proofB, proofC);
        bytes32[] memory huge = new bytes32[](33);
        for (uint256 i = 0; i < 33; ++i) {
            huge[i] = _nullifier(1, id);
        }
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.TooManyDelegatedBallots.selector, 33));
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), huge, 0, proofA, proofB, proofC);
    }

    function test_castDelegatedVoteRejectsBadProofAndWrongMode() public {
        uint256 id = _open(_createFutureElection());
        _delegate(id, 1, _commitment(0));
        bytes32[] memory delegators = new bytes32[](1);
        delegators[0] = _nullifier(1, id);
        verifier.setAccept(false);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.InvalidProof.selector, id));
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), delegators, 0, proofA, proofB, proofC);
        verifier.setAccept(true);

        uint256 approvalId = _createApprovalElection();
        (,,,, uint256 start,,,,,) = voting.getElection(approvalId);
        vm.warp(start);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, approvalId));
        voting.castDelegatedVote(
            approvalId, _nullifier(0, approvalId), _commitment(0), delegators, 0, proofA, proofB, proofC
        );
    }

    function test_redeemedDelegationCannotBeRevokedOrReused() public {
        uint256 id = _open(_createFutureElection());
        _delegate(id, 1, _commitment(0));
        bytes32[] memory delegators = new bytes32[](1);
        delegators[0] = _nullifier(1, id);
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), delegators, 0, proofA, proofB, proofC);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.DelegationRedeemed.selector, id, _nullifier(1, id)));
        voting.revokeDelegation(id, _nullifier(1, id), proofA, proofB, proofC);
        // The delegator's direct ballot now hits the spent nullifier.
        vm.expectRevert(
            abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, id, _nullifier(1, id))
        );
        _cast(id, 1, 1);
    }

    function test_delegateVoteRejectsAfterFinalize() public {
        uint256 id = _createFutureElection();
        (,,,,, uint256 end,,,,) = voting.getElection(id);
        vm.warp(end + 1);
        voting.finalize(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.AlreadyFinalized.selector, id));
        _delegate(id, 1, _commitment(0));
    }

    function test_delegationViewsRejectUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.delegationOf(99, _nullifier(1, 99));
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.delegationRedeemed(99, _nullifier(1, 99));
    }

    function test_delegateBeforeWindowOpensThenRedeem() public {
        // Delegating before the window opens is allowed: the vote is
        // lent early and redeemed once voting starts.
        uint256 id = _createFutureElection();
        _delegate(id, 1, _commitment(0));
        _open(id);
        bytes32[] memory delegators = new bytes32[](1);
        delegators[0] = _nullifier(1, id);
        voting.castDelegatedVote(id, _nullifier(0, id), _commitment(0), delegators, 1, proofA, proofB, proofC);
        (uint256[] memory tallies, uint256 total,,) = voting.results(id);
        assertEq(tallies[1], 2);
        assertEq(total, 2);
    }
}
