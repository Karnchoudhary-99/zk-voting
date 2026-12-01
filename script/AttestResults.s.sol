// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title AttestResults — anchor a finalized election's result on-chain
/// @notice The operator-side companion to `ExportResults.s.sol` for
///   `ZkVoting.attestResults`: after an election finalizes, anchor its
///   result hash on-chain so anyone holding the exported result can
///   check it against the chain.
///
///   Required env:
///     ZKVOTING    — 0x address of a deployed ZkVoting contract
///     ELECTION_ID — the finalized election to attest
///
///   Usage (simulation — no broadcast, nothing leaves the machine):
///     ZKVOTING=0x... ELECTION_ID=1 forge script script/AttestResults.s.sol
///   With `--broadcast` (and a funded `--private-key`) the same
///   command attests the result on a live network.
///
///   The contract itself validates the call (election exists,
///   finalized, not already attested) and reverts with a named error
///   when one is wrong — the script adds no second layer of checks.
///   Before attesting, export the result and check the hash the tool
///   computes matches what the chain will store:
///     forge script script/ExportResults.s.sol
///     python3 tools/voter_tool.py attestation-hash \
///       --results exports/election-<id>-results.json
///   The audit then verifies the anchor:
///     python3 tools/voter_tool.py audit-results --results \
///       exports/election-<id>-results.json --ballots \
///       exports/election-<id>-ballots.json --voters voters.json \
///       --election-id <id>
///
///   There is no dry-run path that deploys a fresh system (unlike
///   `CreateElection.s.sol` / `FixVoterRoot.s.sol`): attesting needs
///   a finalized election with real ballots, so a fresh deploy has
///   nothing to attest. CI does not dry-run this script for the same
///   reason; the flow is covered by `test/ExportResults.t.sol` (which
///   attests before exporting) and by the demo's attestation step.
contract AttestResults is Script {
    function run() external {
        address votingAddress = vm.envAddress("ZKVOTING");
        uint256 electionId = vm.envUint("ELECTION_ID");
        ZkVoting voting = ZkVoting(votingAddress);

        vm.startBroadcast();
        voting.attestResults(electionId);
        vm.stopBroadcast();

        console.log("results attested for election:", electionId);
        console.log("attestation hash:");
        console.logBytes32(voting.attestationOf(electionId));
    }
}
