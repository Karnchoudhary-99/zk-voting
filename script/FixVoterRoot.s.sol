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

/// @title FixVoterRoot — fix an election's voter root from the environment
/// @notice The operator-side companion to `CreateElection.s.sol` for
///   `ZkVoting.setElectionVoterRoot`: replace a stale root with the
///   corrected one before the election's voting window opens.
///
///   Required env:
///     ELECTION_ID — the election to fix
///     VOTER_ROOT  — 0x hex Merkle root of the corrected voter set
///                   (weighted leaves for a weighted election)
///   Optional env:
///     ZKVOTING — 0x address of a deployed ZkVoting contract; when
///                unset the script deploys a fresh system (with a
///                MockVerifier, for demos and dry runs), creates an
///                election from a stale two-voter root opening in an
///                hour, and fixes it to the full three-voter root —
///                the same walkthrough `Demo.s.sol` runs.
///
///   Usage (simulation — no broadcast, nothing leaves the machine):
///     ELECTION_ID=1 VOTER_ROOT=0x... ZKVOTING=0x... \
///       forge script script/FixVoterRoot.s.sol
///   With `--broadcast` (and a funded `--private-key`) the same
///   command fixes the root on a live network.
///
///   The contract itself validates the call (election exists, not
///   finalized/cancelled, voting has not opened yet, root non-zero)
///   and reverts with a named error when one is wrong — the script
///   adds no second layer of checks. Cross-check the root against
///   the voter set first (`tools/voter_tool.py root --voters
///   voters.json`); the contract cannot tell a correct root from a
///   wrong one, only a zero one.
contract FixVoterRoot is Script {
    function run() external {
        uint256 electionId = vm.envUint("ELECTION_ID");
        bytes32 voterRoot = vm.envBytes32("VOTER_ROOT");
        address zkVotingAddress = vm.envOr("ZKVOTING", address(0));

        require(voterRoot != bytes32(0), "FixVoterRoot: VOTER_ROOT is zero");

        vm.startBroadcast();
        ZkVoting voting;
        if (zkVotingAddress == address(0)) {
            // No deployment given: stand up a fresh system and an
            // election built from a stale two-voter root, so the fix
            // has something real to correct.
            new VoterRegistry();
            NullifierRegistry nullifiers = new NullifierRegistry();
            MockVerifier verifier = new MockVerifier();
            voting = new ZkVoting(verifier, nullifiers);
            nullifiers.transferOwnership(address(voting));
            console.log("deployed fresh ZkVoting:", address(voting));
            bytes32[] memory stale = new bytes32[](2);
            stale[0] = Identity.computeCommitment(0xA11CE, 0xB001);
            stale[1] = Identity.computeCommitment(0xB0B5, 0xB002);
            string[] memory choices = new string[](2);
            choices[0] = "Red Rover";
            choices[1] = "Blue Rover";
            electionId = voting.createElection(
                "Best Mars Rover",
                choices,
                Merkle.computeRoot(stale),
                IVerifier(address(0)),
                block.timestamp,
                block.timestamp + 1 hours,
                block.timestamp + 2 hours
            );
            console.log("election created (stale root):", electionId);
        } else {
            voting = ZkVoting(zkVotingAddress);
        }

        voting.setElectionVoterRoot(electionId, voterRoot);
        console.log("voter root fixed for election:", electionId);
        console.log("new voter root:");
        console.logBytes32(voterRoot);
        vm.stopBroadcast();
    }
}
