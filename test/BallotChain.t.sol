// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title BallotChainTest — the tamper-evident ballot chain
/// @notice Each election's ballot chain head starts at the genesis
///   hash (`computeBallotChainGenesis`) and steps on every cast
///   ballot with `keccak256(prevHead, nullifier, voteData)`, where
///   `voteData` is the ballot's fourth public input. Covers: genesis
///   at creation, the head after one and two ballots (recomputed from
///   the pure helpers), order sensitivity (the same ballots in the
///   opposite order hash differently), the `BallotChained` event
///   (ballot index + new head), chaining in all four voting modes,
///   the unknown-election revert, the chain surviving a pre-open
///   voter-root fix (the genesis binds the election id, not the
///   root), and the head freezing when the election is cancelled.
contract BallotChainTest is Test {
    /// @notice Order of the alt_bn128 scalar field (see `ZkVoting`,
    ///   which holds the same constant): the weighted ballot's bound
    ///   value is a hash reduced modulo this.
    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;
    bytes32 internal weightedRoot;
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

        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = Identity.computeWeightedLeaf(commitments[0], 3);
        leaves[1] = Identity.computeWeightedLeaf(commitments[1], 2);
        leaves[2] = Identity.computeWeightedLeaf(commitments[2], 1);
        weightedRoot = Merkle.computeRoot(leaves);
    }

    function _choices(uint256 count) internal pure returns (string[] memory choices) {
        choices = new string[](count);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
        if (count > 2) choices[2] = "Green Rover";
    }

    function _createElection(uint256 startDelay) internal returns (uint256) {
        return voting.createElection(
            "Best Mars Rover",
            _choices(2),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + startDelay,
            block.timestamp + startDelay + 1 days
        );
    }

    /// @notice The head is the genesis hash before any ballot is cast.
    function test_genesisHeadAtCreation() public {
        uint256 id = _createElection(0);
        assertEq(voting.ballotChainHeadOf(id), voting.computeBallotChainGenesis(id));
    }

    /// @notice After one ballot the head is one step from the genesis.
    function test_headAfterOneBallot() public {
        uint256 id = _createElection(0);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        bytes32 expected = voting.computeBallotChainStep(voting.computeBallotChainGenesis(id), nullifier1, 0);
        assertEq(voting.ballotChainHeadOf(id), expected);
    }

    /// @notice After two ballots the head is two steps from the genesis.
    function test_headAfterTwoBallots() public {
        uint256 id = _createElection(0);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
        bytes32 head = voting.computeBallotChainStep(voting.computeBallotChainGenesis(id), nullifier1, 0);
        head = voting.computeBallotChainStep(head, nullifier2, 1);
        assertEq(voting.ballotChainHeadOf(id), head);
    }

    /// @notice The same ballots in the opposite order hash differently:
    ///   the chain commits to cast order, not just the ballot set.
    function test_ballotOrderChangesHead() public {
        uint256 idA = _createElection(0);
        voting.castVote(idA, nullifier1, 0, proofA, proofB, proofC);
        voting.castVote(idA, nullifier2, 1, proofA, proofB, proofC);
        bytes32 headA = voting.ballotChainHeadOf(idA);

        // The second election needs its own nullifiers: the same
        // identities vote there with election-scoped nullifiers.
        bytes32 nullifier1b = Identity.computeNullifier(0xB001, 2);
        bytes32 nullifier2b = Identity.computeNullifier(0xB002, 2);
        uint256 idB = _createElection(0);
        voting.castVote(idB, nullifier2b, 1, proofA, proofB, proofC);
        voting.castVote(idB, nullifier1b, 0, proofA, proofB, proofC);
        bytes32 headB = voting.ballotChainHeadOf(idB);
        assertTrue(headA != headB, "reordered ballots must hash differently");
    }

    /// @notice `BallotChained` fires per ballot with the 0-based index
    ///   and the new head — the event stream replays the chain.
    function test_ballotChainedEvent() public {
        uint256 id = _createElection(0);
        bytes32 genesis = voting.computeBallotChainGenesis(id);
        bytes32 head1 = voting.computeBallotChainStep(genesis, nullifier1, 0);
        vm.expectEmit(true, true, true, false);
        emit ZkVoting.BallotChained(id, 0, head1);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        bytes32 head2 = voting.computeBallotChainStep(head1, nullifier2, 1);
        vm.expectEmit(true, true, true, false);
        emit ZkVoting.BallotChained(id, 1, head2);
        voting.castVote(id, nullifier2, 1, proofA, proofB, proofC);
    }

    /// @notice An approval ballot chains its bitmask as the vote data.
    function test_approvalBallotChainsBitmask() public {
        uint256 id = voting.createApprovalElection(
            "Best Mars Rover - approval",
            _choices(3),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        // Voter 1 approves Red + Green (bits 0 and 2 = 5).
        voting.castApprovalVote(id, Identity.computeNullifier(0xB001, id), 5, proofA, proofB, proofC);
        bytes32 expected = voting.computeBallotChainStep(
            voting.computeBallotChainGenesis(id), Identity.computeNullifier(0xB001, id), 5
        );
        assertEq(voting.ballotChainHeadOf(id), expected);
    }

    /// @notice A ranked ballot chains its packed ranking as the vote data.
    function test_rankedBallotChainsPackedRanking() public {
        uint256 id = voting.createRankedElection(
            "Best Mars Rover - ranked",
            _choices(3),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        // Ranking Blue > Green > Red packs to 1 | 2<<4 | 0<<8 = 33.
        uint256[] memory ranking = new uint256[](3);
        ranking[0] = 1;
        ranking[1] = 2;
        ranking[2] = 0;
        voting.castRankedVote(id, Identity.computeNullifier(0xB001, id), ranking, proofA, proofB, proofC);
        bytes32 expected = voting.computeBallotChainStep(
            voting.computeBallotChainGenesis(id), Identity.computeNullifier(0xB001, id), 33
        );
        assertEq(voting.ballotChainHeadOf(id), expected);
    }

    /// @notice A weighted ballot chains the bound (choice, weight)
    ///   value — the same fourth public input the proof binds.
    function test_weightedBallotChainsBoundValue() public {
        uint256 id = voting.createWeightedElection(
            "Best Mars Rover - weighted",
            _choices(2),
            weightedRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
        uint256 bound = uint256(keccak256(abi.encode(uint256(0), uint256(3)))) % SCALAR_FIELD;
        voting.castWeightedVote(id, Identity.computeNullifier(0xB001, id), 0, 3, proofA, proofB, proofC);
        bytes32 expected = voting.computeBallotChainStep(
            voting.computeBallotChainGenesis(id), Identity.computeNullifier(0xB001, id), bound
        );
        assertEq(voting.ballotChainHeadOf(id), expected);
    }

    /// @notice Reading the chain head of an unknown election reverts.
    function test_unknownElectionReverts() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.ballotChainHeadOf(99);
    }

    /// @notice A pre-open voter-root fix leaves the chain untouched:
    ///   the genesis binds the election id, not the root, and no
    ///   ballot exists yet to chain.
    function test_rootFixDoesNotChangeChain() public {
        bytes32[] memory two = new bytes32[](2);
        two[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        two[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        bytes32 staleRoot = Merkle.computeRoot(two);
        uint256 id = voting.createElection(
            "Best Mars Rover",
            _choices(2),
            staleRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        bytes32 genesis = voting.computeBallotChainGenesis(id);
        assertEq(voting.ballotChainHeadOf(id), genesis);
        voting.setElectionVoterRoot(id, voterRoot);
        assertEq(voting.ballotChainHeadOf(id), genesis, "root fix must not move the chain head");
        vm.warp(block.timestamp + 1 hours + 1);
        voting.castVote(id, Identity.computeNullifier(0xB003, id), 0, proofA, proofB, proofC);
        bytes32 expected = voting.computeBallotChainStep(genesis, Identity.computeNullifier(0xB003, id), 0);
        assertEq(voting.ballotChainHeadOf(id), expected);
    }

    /// @notice Cancelling freezes the chain: the head after one ballot
    ///   is the head forever, since no further ballot can be cast.
    function test_cancelledElectionChainFrozen() public {
        uint256 id = _createElection(0);
        voting.castVote(id, nullifier1, 0, proofA, proofB, proofC);
        bytes32 head = voting.ballotChainHeadOf(id);
        voting.cancelElection(id);
        vm.warp(block.timestamp + 1 days + 1);
        assertEq(voting.ballotChainHeadOf(id), head);
    }
}
