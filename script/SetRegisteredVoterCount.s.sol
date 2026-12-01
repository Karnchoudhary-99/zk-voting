// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title SetRegisteredVoterCount — declare an election's voter count from the environment
/// @notice The operator-side companion to `CreateElection.s.sol` for
///   `ZkVoting.setRegisteredVoterCount`: tell the contract how many
///   voters an election's root covers, so `turnoutOf` can report
///   turnout in basis points and dashboards can show it live.
///
///   Required env:
///     ELECTION_ID       — the election to declare the count on
///     REGISTERED_VOTERS — how many voters the election's root covers
///                         (0 clears the declaration)
///   Optional env:
///     ZKVOTING — 0x address of a deployed ZkVoting contract; when
///                unset the script deploys a fresh system (with a
///                MockVerifier, for demos and dry runs), creates an
///                election from the three-voter root opening in an
///                hour, and declares 3 voters on it — the same
///                walkthrough `Demo.s.sol` runs.
///
///   Usage (simulation — no broadcast, nothing leaves the machine):
///     ELECTION_ID=1 REGISTERED_VOTERS=3 ZKVOTING=0x... \
///       forge script script/SetRegisteredVoterCount.s.sol
///   With `--broadcast` (and a funded `--private-key`) the same
///   command declares the count on a live network.
///
///   The count is the authority's word — the contract cannot count a
///   Merkle root's leaves — so declare it from the voter set the root
///   was actually built over. An understated count reports turnout
///   over 100% rather than being capped: the overrun is the signal
///   the declaration disagrees with the ballots. The contract itself
///   validates the call (election exists, not finalized/cancelled,
///   voting has not opened yet) and reverts with a named error when
///   one is wrong — the script adds no second layer of checks.
contract SetRegisteredVoterCount is Script {
    function run() external {
        uint256 electionId = vm.envUint("ELECTION_ID");
        uint256 registeredVoters = vm.envUint("REGISTERED_VOTERS");
        address zkVotingAddress = vm.envOr("ZKVOTING", address(0));

        vm.startBroadcast();
        ZkVoting voting;
        if (zkVotingAddress == address(0)) {
            // No deployment given: stand up a fresh system and an
            // election opening in an hour, so the count has a real
            // election to describe. A zero count on this path becomes
            // 3, the size of the fixture voter set the root covers.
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
            if (registeredVoters == 0) registeredVoters = 3;
        } else {
            voting = ZkVoting(zkVotingAddress);
        }

        voting.setRegisteredVoterCount(electionId, registeredVoters);
        console.log("registered voters declared for election:", electionId);
        console.log("registered voters:");
        console.log(registeredVoters);
        (,, uint256 turnoutBps) = voting.turnoutOf(electionId);
        console.log("turnout so far (bps):");
        console.log(turnoutBps);
        vm.stopBroadcast();
    }
}
