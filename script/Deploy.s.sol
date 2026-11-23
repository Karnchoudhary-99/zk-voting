// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";

/// @title Deploy — deploy the ballot-commitment registries
/// @notice Deploys VoterRegistry and NullifierRegistry. The deployer is the
///   initial owner of both; ownership of the NullifierRegistry is meant to
///   be transferred to the ZkVoting contract once it is deployed (next
///   roadmap chunk), so only the voting contract can spend nullifiers.
///
///   Usage:
///     forge script script/Deploy.s.sol --rpc-url <url> --broadcast
contract Deploy is Script {
    function run() external {
        vm.startBroadcast();

        VoterRegistry voterRegistry = new VoterRegistry();
        NullifierRegistry nullifierRegistry = new NullifierRegistry();

        vm.stopBroadcast();

        console.log("VoterRegistry:     ", address(voterRegistry));
        console.log("NullifierRegistry: ", address(nullifierRegistry));
        console.log("Owner (both):      ", voterRegistry.owner());
    }
}
