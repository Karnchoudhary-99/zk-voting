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

/// @title SetChallengePeriod — set an election's challenge period from the environment
/// @notice The operator-side companion to `CreateElection.s.sol` for
///   `ZkVoting.setChallengePeriod`: give an election a cooling-off
///   delay between its voting window closing and finalization, so
///   auditors get time to check the ballots and the tally against the
///   chain before the result becomes immutable.
///
///   Required env:
///     ELECTION_ID      — the election to set the period on
///     CHALLENGE_PERIOD — seconds of cooling-off after votingEnd
///                        (0 clears the delay; max 365 days)
///   Optional env:
///     ZKVOTING — 0x address of a deployed ZkVoting contract; when
///                unset the script deploys a fresh system (with a
///                MockVerifier, for demos and dry runs), creates an
///                election from the three-voter root opening in an
///                hour, and sets a 1-day challenge period on it —
///                the same walkthrough `Demo.s.sol` runs.
///
///   Usage (simulation — no broadcast, nothing leaves the machine):
///     ELECTION_ID=1 CHALLENGE_PERIOD=86400 ZKVOTING=0x... \
///       forge script script/SetChallengePeriod.s.sol
///   With `--broadcast` (and a funded `--private-key`) the same
///   command sets the period on a live network.
///
///   The contract itself validates the call (election exists, not
///   finalized/cancelled, voting has not opened yet, period within
///   the 365-day cap) and reverts with a named error when one is
///   wrong — the script adds no second layer of checks.
contract SetChallengePeriod is Script {
    function run() external {
        uint256 electionId = vm.envUint("ELECTION_ID");
        uint256 challengePeriod = vm.envUint("CHALLENGE_PERIOD");
        address zkVotingAddress = vm.envOr("ZKVOTING", address(0));

        vm.startBroadcast();
        ZkVoting voting;
        if (zkVotingAddress == address(0)) {
            // No deployment given: stand up a fresh system and an
            // election opening in an hour, so the period has
            // something real to delay. A zero period on this path
            // becomes 1 day, so the dry run shows a real delay.
            new VoterRegistry();
            NullifierRegistry nullifiers = new NullifierRegistry();
            MockVerifier verifier = new MockVerifier();
            voting = new ZkVoting(verifier, nullifiers);
            nullifiers.transferOwnership(address(voting));
            console.log("deployed fresh ZkVoting:", address(voting));
            bytes32[] memory commitments = new bytes32[](3);
            commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
            commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
            commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
            string[] memory choices = new string[](2);
            choices[0] = "Red Rover";
            choices[1] = "Blue Rover";
            electionId = voting.createElection(
                "Best Mars Rover",
                choices,
                Merkle.computeRoot(commitments),
                IVerifier(address(0)),
                block.timestamp,
                block.timestamp + 1 hours,
                block.timestamp + 2 hours
            );
            console.log("election created:", electionId);
            if (challengePeriod == 0) challengePeriod = 1 days;
        } else {
            voting = ZkVoting(zkVotingAddress);
        }

        voting.setChallengePeriod(electionId, challengePeriod);
        console.log("challenge period set for election:", electionId);
        console.log("challenge period (seconds):");
        console.log(challengePeriod);
        console.log("earliest finalize at:");
        console.log(voting.finalizeAt(electionId));
        vm.stopBroadcast();
    }
}
