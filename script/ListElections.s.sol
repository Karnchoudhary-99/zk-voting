// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title ListElections — print every election on a deployed ZkVoting
/// @notice The operator-side companion to `getElectionIds`: pages the
///   ids (election ids are dense from 1, so the listing is complete)
///   and prints one row per election — id, title, mode, state,
///   tallies, total votes and current winner. Read-only against a
///   deployed contract: no broadcast, no state change.
///
///   Optional env:
///     ZKVOTING  — 0x address of a deployed ZkVoting contract; when
///                  unset the script deploys a fresh system (with a
///                  MockVerifier, for demos and dry runs) and creates
///                  two elections (single + approval) so the listing
///                  has something to show.
///     PAGE_SIZE — ids per page (default 10); the script pages until
///                  it has listed every election.
///
///   Usage (against any RPC — local Anvil, testnet, mainnet):
///     ZKVOTING=0x... forge script script/ListElections.s.sol --rpc-url <url>
///   Dry run (no deployment):
///     forge script script/ListElections.s.sol
///
///   Mode numbers: 0 single, 1 approval, 2 ranked, 3 weighted.
///   The winner is the current leader before finalization and the
///   finalized winner after it — `results` reports both the same way.
contract ListElections is Script {
    function run() external {
        address zkVotingAddress = vm.envOr("ZKVOTING", address(0));
        uint256 pageSize = vm.envOr("PAGE_SIZE", uint256(10));
        require(pageSize > 0, "ListElections: PAGE_SIZE is zero");

        vm.startBroadcast();
        ZkVoting voting;
        if (zkVotingAddress == address(0)) {
            // No deployment given: stand up a fresh system with two
            // elections, so the listing has something to show.
            NullifierRegistry nullifiers = new NullifierRegistry();
            MockVerifier verifier = new MockVerifier();
            voting = new ZkVoting(verifier, nullifiers);
            nullifiers.transferOwnership(address(voting));
            console.log("deployed fresh ZkVoting:", address(voting));
            bytes32[] memory commitments = new bytes32[](3);
            commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
            commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
            commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
            bytes32 voterRoot = Merkle.computeRoot(commitments);
            string[] memory choices = new string[](2);
            choices[0] = "Red Rover";
            choices[1] = "Blue Rover";
            voting.createElection(
                "Best Mars Rover",
                choices,
                voterRoot,
                IVerifier(address(0)),
                block.timestamp,
                block.timestamp + 1 hours,
                block.timestamp + 2 hours
            );
            string[] memory approvalChoices = new string[](3);
            approvalChoices[0] = "Red Rover";
            approvalChoices[1] = "Blue Rover";
            approvalChoices[2] = "Green Rover";
            voting.createApprovalElection(
                "Best Mars Rover - approval",
                approvalChoices,
                voterRoot,
                IVerifier(address(0)),
                block.timestamp,
                block.timestamp + 1 hours,
                block.timestamp + 2 hours
            );
        } else {
            voting = ZkVoting(zkVotingAddress);
        }

        uint256 count = voting.electionCount();
        console.log("elections:");
        console.log(count);
        uint256 offset;
        while (offset < count) {
            uint256[] memory ids = voting.getElectionIds(offset, pageSize);
            for (uint256 i = 0; i < ids.length; ++i) {
                _printElection(voting, ids[i]);
            }
            offset += ids.length;
        }
        vm.stopBroadcast();
    }

    /// @notice One row of the listing: id, title, mode, state,
    ///   tallies, total votes and current winner.
    /// @dev Split out so `run` never holds a full `getElection`
    ///   tuple and the page loop together on the EVM stack.
    function _printElection(ZkVoting voting, uint256 electionId) internal view {
        string memory title;
        bool finalized;
        bool cancelled;
        {
            (string memory t,,,,,, bool fin, bool can,,) = voting.getElection(electionId);
            title = t;
            finalized = fin;
            cancelled = can;
        }
        (uint256[] memory tallies, uint256 total, uint256 winner,) = voting.results(electionId);
        console.log("---");
        console.log("id:");
        console.log(electionId);
        console.log("title:");
        console.log(title);
        console.log("mode (0 single, 1 approval, 2 ranked, 3 weighted):");
        console.log(uint8(voting.electionMode(electionId)));
        console.log("finalized:");
        console.log(finalized);
        console.log("cancelled:");
        console.log(cancelled);
        console.log("total votes:");
        console.log(total);
        console.log("winner:");
        console.log(winner);
        for (uint256 i = 0; i < tallies.length; ++i) {
            console.log("tally:");
            console.log(tallies[i]);
        }
    }
}
