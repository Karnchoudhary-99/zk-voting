// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {ZkVoting} from "../src/ZkVoting.sol";
import {ResultsJson} from "./ResultsJson.sol";

/// @title ExportResults — export one election's on-chain results as JSON
/// @notice Reads a deployed `ZkVoting` election and writes
///   `exports/election-<id>-results.json` — the file the independent
///   auditor feeds to `tools/voter_tool.py audit-results` together with
///   the ballot list collected from `BallotCast` events and the voter
///   set. Read-only: no broadcast, no state change.
///
///   Usage (against any RPC — local Anvil, testnet, mainnet):
///     ZK_VOTING=0x... ELECTION_ID=1 forge script script/ExportResults.s.sol --rpc-url <url>
///
///   The ballots file is NOT produced here: ballots live only in
///   `BallotCast` events, so the operator collects them from the event
///   log (e.g. `cast logs`) into `exports/election-<id>-ballots.json`
///   in the `{"ballots": [{"nullifier": "0x...", "choice": 0}]}` shape.
contract ExportResults is Script {
    function run() external {
        address votingAddress = vm.envAddress("ZK_VOTING");
        uint256 electionId = vm.envUint("ELECTION_ID");
        ZkVoting voting = ZkVoting(votingAddress);

        string memory json = ResultsJson.electionResultsJson(voting, electionId);
        string memory path = string.concat("exports/election-", vm.toString(electionId), "-results.json");
        vm.writeFile(path, json);
        console.log("wrote %s", path);
        console.log(json);
    }
}
