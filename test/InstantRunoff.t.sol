// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @notice Instant-runoff tests: stored ranked ballots, the IRV count,
///   its tie-break, and the classic case where IRV disagrees with the
///   Borda winner (Borda stays the finalized result; IRV is the
///   auditable second opinion).
contract InstantRunoffTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;

    // Five voters, so the Borda/IRV disagreement test has its 2-2-1 split.
    uint256[5] internal secrets =
        [uint256(0xA11CE), uint256(0xB0B5), uint256(0xCAFE), uint256(0xD00D), uint256(0xE771)];
    uint256[5] internal nullifierSecrets =
        [uint256(0xB001), uint256(0xB002), uint256(0xB003), uint256(0xB004), uint256(0xB005)];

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

        bytes32[] memory commitments = new bytes32[](5);
        for (uint256 i = 0; i < 5; ++i) {
            commitments[i] = Identity.computeCommitment(secrets[i], nullifierSecrets[i]);
        }
        voterRoot = Merkle.computeRoot(commitments);
    }

    function _choices3() internal pure returns (string[] memory choices) {
        choices = new string[](3);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
        choices[2] = "Green Rover";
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

    function _ranking(uint256 a, uint256 b, uint256 c) internal pure returns (uint256[] memory ranking) {
        ranking = new uint256[](3);
        ranking[0] = a;
        ranking[1] = b;
        ranking[2] = c;
    }

    function _nullifier(uint256 voter, uint256 electionId) internal view returns (bytes32) {
        return Identity.computeNullifier(nullifierSecrets[voter], electionId);
    }

    function _cast(uint256 electionId, uint256 voter, uint256[] memory ranking) internal {
        voting.castRankedVote(electionId, _nullifier(voter, electionId), ranking, proofA, proofB, proofC);
    }

    function test_storedBallotsAreReplayable() public {
        uint256 id = _createRankedElection();
        _cast(id, 0, _ranking(2, 0, 1));
        _cast(id, 1, _ranking(0, 1, 2));
        assertEq(voting.rankedBallotCount(id), 2);
        (, uint256 total,,) = voting.results(id);
        assertEq(voting.rankedBallotCount(id), total, "stored ballots != totalVotes");
        // [2,0,1] packs as 2 | 0<<4 | 1<<8 = 258; [0,1,2] as 0 | 1<<4 | 2<<8 = 528.
        assertEq(voting.rankedBallotAt(id, 0), 258);
        assertEq(voting.rankedBallotAt(id, 1), 528);
    }

    function test_rankedBallotAtOutOfRangeReverts() public {
        uint256 id = _createRankedElection();
        _cast(id, 0, _ranking(2, 0, 1));
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.BallotIndexOutOfRange.selector, id, 1));
        voting.rankedBallotAt(id, 1);
    }

    function test_irvMajorityInFirstRound() public {
        uint256 id = _createRankedElection();
        _cast(id, 0, _ranking(0, 1, 2));
        _cast(id, 1, _ranking(0, 2, 1));
        _cast(id, 2, _ranking(1, 0, 2));
        (uint256 winner, uint256 rounds) = voting.irvWinner(id);
        assertEq(winner, 0);
        assertEq(rounds, 1);
    }

    function test_irvEliminationFlowsBallots() public {
        uint256 id = _createRankedElection();
        // One first-preference vote each: 1-1-1, no majority. The tie
        // for lowest is broken by eliminating the highest-index choice
        // (Green, 2); its ballot flows to Red, who wins 2-1 in round 2.
        _cast(id, 0, _ranking(0, 1, 2));
        _cast(id, 1, _ranking(1, 2, 0));
        _cast(id, 2, _ranking(2, 0, 1));
        (uint256 winner, uint256 rounds) = voting.irvWinner(id);
        assertEq(winner, 0);
        assertEq(rounds, 2);
    }

    function test_irvCanDisagreeWithBorda() public {
        uint256 id = _createRankedElection();
        // Red > Blue > Green x2, Blue > Green > Red x2, Green > Red > Blue x1.
        // Borda: Red 2*2 + 2*0 + 1*1 = 5, Blue 2*1 + 2*2 + 1*0 = 6,
        // Green 2*0 + 2*1 + 1*2 = 4 — Borda winner Blue (broad support).
        // IRV: round 1 is 2-2-1, Green is eliminated, its ballot flows
        // to Red, who wins 3-2 in round 2 (first-preference majority).
        _cast(id, 0, _ranking(0, 1, 2));
        _cast(id, 1, _ranking(0, 1, 2));
        _cast(id, 2, _ranking(1, 2, 0));
        _cast(id, 3, _ranking(1, 2, 0));
        _cast(id, 4, _ranking(2, 0, 1));
        (,, uint256 bordaWinner,) = voting.results(id);
        assertEq(bordaWinner, 1, "Borda winner should be Blue");
        (uint256 irv, uint256 rounds) = voting.irvWinner(id);
        assertEq(irv, 0, "IRV winner should be Red");
        assertEq(rounds, 2);
    }

    function test_irvRevertsWithNoBallots() public {
        uint256 id = _createRankedElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.NoBallots.selector, id));
        voting.irvWinner(id);
    }

    function test_irvRevertsForNonRankedElection() public {
        uint256 id = _createSingleElection();
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.irvWinner(id);
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.WrongVotingMode.selector, id));
        voting.rankedBallotCount(id);
    }

    function test_irvRevertsForUnknownElection() public {
        vm.expectRevert(abi.encodeWithSelector(ZkVoting.ElectionNotFound.selector, 99));
        voting.irvWinner(99);
    }

    /// @notice The on-chain IRV count matches an independent reference
    ///   implementation over 25 seeded random elections.
    /// @dev The reference works on unpacked ranking lists, not the
    ///   packed uint256s, so this also catches packing mistakes and
    ///   any ballot the contract stores wrong.
    function test_irvMatchesReferenceImplementation() public {
        for (uint256 trial = 0; trial < 25; ++trial) {
            uint256 id = _createRankedElection();
            uint256[][] memory rankings = new uint256[][](3);
            for (uint256 v = 0; v < 3; ++v) {
                rankings[v] = _randomRanking(uint256(keccak256(abi.encode(trial, v))), 3);
                _cast(id, v, rankings[v]);
            }
            (uint256 onchainWinner, uint256 onchainRounds) = voting.irvWinner(id);
            (uint256 refWinner, uint256 refRounds) = _referenceIrv(rankings, 3);
            assertEq(onchainWinner, refWinner, "IRV winner != reference");
            assertEq(onchainRounds, refRounds, "IRV rounds != reference");
        }
    }

    function _randomRanking(uint256 seed, uint256 n) internal pure returns (uint256[] memory ranking) {
        ranking = new uint256[](n);
        for (uint256 i = 0; i < n; ++i) {
            ranking[i] = i;
        }
        for (uint256 i = n - 1; i > 0; --i) {
            uint256 j = uint256(keccak256(abi.encode(seed, i))) % (i + 1);
            uint256 tmp = ranking[i];
            ranking[i] = ranking[j];
            ranking[j] = tmp;
        }
    }

    function _referenceIrv(uint256[][] memory rankings, uint256 n)
        internal
        pure
        returns (uint256 winner, uint256 rounds)
    {
        bool[] memory eliminated = new bool[](n);
        uint256 remaining = n;
        uint256 total = rankings.length;
        while (true) {
            ++rounds;
            uint256[] memory counts = new uint256[](n);
            for (uint256 b = 0; b < total; ++b) {
                for (uint256 r = 0; r < n; ++r) {
                    uint256 choice = rankings[b][r];
                    if (!eliminated[choice]) {
                        ++counts[choice];
                        break;
                    }
                }
            }
            for (uint256 i = 0; i < n; ++i) {
                if (!eliminated[i] && counts[i] * 2 > total) return (i, rounds);
            }
            uint256 lowest = type(uint256).max;
            uint256 victim;
            for (uint256 i = 0; i < n; ++i) {
                if (!eliminated[i] && counts[i] <= lowest) {
                    lowest = counts[i];
                    victim = i;
                }
            }
            eliminated[victim] = true;
            if (--remaining == 1) {
                for (uint256 i = 0; i < n; ++i) {
                    if (!eliminated[i]) return (i, rounds);
                }
            }
        }
    }
}
