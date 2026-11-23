// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {Identity} from "../src/Identity.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";

/// @title Demo — end-to-end ballot-commitment flow
/// @notice Walks the full commitment flow with three sample voters:
///   1. each voter derives a commitment from secret + nullifier secret
///      (secrets never leave this script — only commitments go on-chain);
///   2. the authority batch-registers the three commitments;
///   3. voter 1 casts a ballot by publishing the election-1 nullifier;
///   4. voter 1 tries to vote again — the same nullifier is rejected.
///
///   Usage (simulation, no broadcast):
///     forge script script/Demo.s.sol
contract Demo is Script {
    uint256 internal constant ELECTION_ID = 1;

    function run() external {
        vm.startBroadcast();

        VoterRegistry registry = new VoterRegistry();
        NullifierRegistry nullifiers = new NullifierRegistry();

        // Three sample voters. In production each voter generates these
        // secrets locally and only ever shares the commitment.
        bytes32[] memory commitments = new bytes32[](3);
        commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        registry.registerBatch(commitments);
        console.log("registered voters:     ", registry.registeredCount());

        // Voter 1's ballot: the nullifier for election 1. It reveals
        // nothing about which of the three commitments voted.
        bytes32 nullifier = Identity.computeNullifier(0xB001, ELECTION_ID);
        nullifiers.spendNullifier(ELECTION_ID, nullifier);
        console.log("ballots in election 1: ", nullifiers.spentCount(ELECTION_ID));

        // Voter 1 votes again with the same identity: same nullifier.
        try nullifiers.spendNullifier(ELECTION_ID, nullifier) {
            console.log("ERROR: double vote was accepted");
        } catch {
            console.log("double vote rejected:  nullifier already spent");
        }

        vm.stopBroadcast();
    }
}
