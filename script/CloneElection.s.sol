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

/// @title CloneElection — re-run an election from environment variables
/// @notice The operator-side companion to `CreateElection.s.sol` for
///   `ZkVoting.cloneElection`: copy a finished (or cancelled)
///   election's configuration — choices, voter root, pinned verifier,
///   mode and quorum — into a fresh election with a new title and
///   window. The clone starts empty, so the re-run never inherits
///   the source's votes, and voters who voted in the source can vote
///   again (nullifiers are per-election).
///
///   Required env:
///     SOURCE_ID — the election to clone
///     TITLE     — title for the clone, e.g. "Best Mars Rover - rerun"
///   Optional env:
///     VOTING_START_HOURS — hours from now until the clone's window
///       opens (default 0 — opens immediately)
///     VOTING_DURATION_HOURS — length of the clone's window in hours
///       (default 24)
///     ZKVOTING — 0x address of a deployed ZkVoting contract; when
///                unset the script deploys a fresh system (with a
///                MockVerifier, for demos and dry runs), creates and
///                finalizes a two-voter election, and clones it — the
///                same walkthrough `Demo.s.sol` runs in step 15.
///
///   Usage (simulation — no broadcast, nothing leaves the machine):
///     SOURCE_ID=1 TITLE="Best Mars Rover - rerun" ZKVOTING=0x... \
///       forge script script/CloneElection.s.sol
///   With `--broadcast` (and a funded `--private-key`) the same
///   command clones the election on a live network.
///
///   The contract itself validates the call (source exists, window
///   valid) and reverts with a named error when one is wrong — the
///   script adds no second layer of checks. The script prints the
///   clone's id and its copied configuration, so the operator can
///   confirm the re-run starts from the same rules before anyone
///   votes in it.
contract CloneElection is Script {
    function run() external {
        uint256 sourceId = vm.envUint("SOURCE_ID");
        string memory title = vm.envString("TITLE");
        uint256 startInHours = vm.envOr("VOTING_START_HOURS", uint256(0));
        uint256 durationHours = vm.envOr("VOTING_DURATION_HOURS", uint256(24));
        address zkVotingAddress = vm.envOr("ZKVOTING", address(0));

        uint256 votingStart = block.timestamp + startInHours * 1 hours;
        uint256 votingEnd = votingStart + durationHours * 1 hours;

        vm.startBroadcast();
        ZkVoting voting;
        if (zkVotingAddress == address(0)) {
            // No deployment given: stand up a fresh system, run a
            // two-voter election to a finish, and clone it, so the
            // operator sees the whole re-run flow end to end.
            new VoterRegistry();
            NullifierRegistry nullifiers = new NullifierRegistry();
            MockVerifier verifier = new MockVerifier();
            voting = new ZkVoting(verifier, nullifiers);
            nullifiers.transferOwnership(address(voting));
            console.log("deployed fresh ZkVoting:", address(voting));
            sourceId = _runSourceElection(voting);
            votingStart = block.timestamp;
            votingEnd = votingStart + durationHours * 1 hours;
        } else {
            voting = ZkVoting(zkVotingAddress);
        }

        uint256 cloneId = voting.cloneElection(sourceId, title, block.timestamp, votingStart, votingEnd);
        console.log("cloned election", sourceId, "->", cloneId);
        (, string[] memory choices, bytes32 root,,,,,,,) = voting.getElection(cloneId);
        console.log("clone title:", title);
        console.log("clone choices:", choices.length);
        console.log("clone voter root:");
        console.logBytes32(root);
        console.log("clone quorum:", voting.quorumOf(cloneId));
        console.log("clone verifier:", address(voting.electionVerifier(cloneId)));
        console.log("clone mode:", uint8(voting.electionMode(cloneId)));
        vm.stopBroadcast();
    }

    /// @notice Run a two-voter election to a finish, for the dry-run path.
    /// @dev Split out of `run` so the proof arrays do not overflow the
    ///   EVM stack — the same reason `Demo.s.sol` splits its steps into
    ///   helpers. The election opens in an hour, takes one ballot per
    ///   choice, and finalizes 1-1 with Red winning the tie.
    function _runSourceElection(ZkVoting voting) internal returns (uint256 sourceId) {
        bytes32[] memory commitments = new bytes32[](2);
        commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        string[] memory sourceChoices = new string[](2);
        sourceChoices[0] = "Red Rover";
        sourceChoices[1] = "Blue Rover";
        sourceId = voting.createElection(
            "Best Mars Rover",
            sourceChoices,
            Merkle.computeRoot(commitments),
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        voting.setQuorum(sourceId, 2);
        console.log("source election created:", sourceId);
        vm.warp(block.timestamp + 1 hours + 1);
        uint256[2] memory proofA = [uint256(1), uint256(2)];
        uint256[2][2] memory proofB = [
            [
                10857046999023057135944570762232829481370756359578518086990519993285655852781,
                11559732032986387107991004021392285783925812861821192530917403151452391805634
            ],
            [
                8495653923123431417604973247489272438418190587263600148770280649306958101930,
                4082367875863433681332203403145435568316851327593401208105741076214120093531
            ]
        ];
        uint256[2] memory proofC = [uint256(1), uint256(2)];
        bytes32 nullifier1 = Identity.computeNullifier(0xB001, sourceId);
        voting.castVote(sourceId, nullifier1, 0, proofA, proofB, proofC);
        bytes32 nullifier2 = Identity.computeNullifier(0xB002, sourceId);
        voting.castVote(sourceId, nullifier2, 1, proofA, proofB, proofC);
        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(sourceId);
        (uint256[] memory tallies, uint256 total, uint256 winner,) = voting.results(sourceId);
        console.log("source tally Red:      ", tallies[0]);
        console.log("source tally Blue:     ", tallies[1]);
        console.log("source total:          ", total);
        console.log("source winner:         ", winner);
    }
}
