// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title Demo — end-to-end private voting flow
/// @notice Walks the full voting flow with three sample voters:
///   1. each voter derives a commitment from secret + nullifier secret
///      (secrets never leave this script — only commitments go on-chain);
///   2. the authority batch-registers the three commitments and builds
///      the voter root over them;
///   3. the authority creates an election ("Best Mars Rover") with that
///      root, opening in an hour, and sets a quorum of 2 ballots;
///   4. voter 1 casts a ballot with the election-1 nullifier — the proof
///      is accepted by the MockVerifier (a test double; the real
///      Groth16 verifier needs the circuit's trusted-setup key);
///   5. voter 1 tries to vote again — the same nullifier is rejected;
///   6. voter 2 votes for the other choice, the window closes, the
///      election is finalized (turnout 2 meets the quorum of 2), and
///      the tally is printed.
///
///   Usage (simulation, no broadcast):
///     forge script script/Demo.s.sol
contract Demo is Script {
    uint256 internal constant ELECTION_ID = 1;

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

    function run() external {
        vm.startBroadcast();

        VoterRegistry registry = new VoterRegistry();
        NullifierRegistry nullifiers = new NullifierRegistry();
        MockVerifier verifier = new MockVerifier();
        ZkVoting voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));

        // Three sample voters. In production each voter generates these
        // secrets locally and only ever shares the commitment.
        bytes32[] memory commitments = new bytes32[](3);
        commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        registry.registerBatch(commitments);
        console.log("registered voters:     ", registry.registeredCount());

        bytes32 voterRoot = Merkle.computeRoot(commitments);

        string[] memory choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
        uint256 electionId = voting.createElection(
            "Best Mars Rover",
            choices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("election created:      ", electionId);

        // A quorum of 2: the election only counts if at least two of
        // the three voters show up. Set before the window opens —
        // after that the bar is frozen.
        voting.setQuorum(ELECTION_ID, 2);
        console.log("quorum set:            ", voting.quorumOf(ELECTION_ID));

        // The window opens in an hour.
        vm.warp(block.timestamp + 1 hours + 1);

        // Voter 1's ballot: the nullifier for election 1. It reveals
        // nothing about which of the three commitments voted.
        bytes32 nullifier1 = Identity.computeNullifier(0xB001, ELECTION_ID);
        voting.castVote(ELECTION_ID, nullifier1, 0, proofA, proofB, proofC);
        console.log("ballots in election 1: ", nullifiers.spentCount(ELECTION_ID));

        // Voter 1 votes again with the same identity: same nullifier.
        try voting.castVote(ELECTION_ID, nullifier1, 1, proofA, proofB, proofC) {
            console.log("ERROR: double vote was accepted");
        } catch {
            console.log("double vote rejected:  nullifier already spent");
        }

        // Voter 2 votes for the other choice.
        bytes32 nullifier2 = Identity.computeNullifier(0xB002, ELECTION_ID);
        voting.castVote(ELECTION_ID, nullifier2, 1, proofA, proofB, proofC);
        console.log("ballots in election 1: ", nullifiers.spentCount(ELECTION_ID));

        // Close the window and finalize: 2 ballots meet the quorum of 2.
        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(ELECTION_ID);
        console.log("final tally Red Rover: ", tallies[0]);
        console.log("final tally Blue Rover:", tallies[1]);
        console.log("total votes:           ", total);
        console.log("quorum met:            ", voting.quorumMet(ELECTION_ID));
        console.log("winning choice:        ", winner);
        console.log("finalized:             ", finalized);

        vm.stopBroadcast();
    }
}
