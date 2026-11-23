// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console} from "forge-std/Script.sol";
import {Merkle} from "../src/Merkle.sol";

/// @title MerkleWrapper — exposes the internal Merkle library for scripts
contract MerkleWrapper {
    function computeRoot(bytes32[] memory leaves) external pure returns (bytes32) {
        return Merkle.computeRoot(leaves);
    }

    function verifyProof(bytes32 root, bytes32 leaf, bytes32[] memory proof) external pure returns (bool) {
        return Merkle.verifyProof(root, leaf, proof);
    }
}

/// @title ExportRoot — recompute a voter root on-chain from a voter-set JSON
/// @notice The authority builds the voter root off-chain with
///   `tools/voter_tool.py root` and passes it to `ZkVoting.createElection`.
///   This script recomputes the same root with the on-chain Merkle library,
///   so a mismatch between the Python tool and the contracts is caught
///   before the election is created instead of after.
///
///   Run (no node needed — pure computation):
///     forge script script/ExportRoot.s.sol --tc ExportRoot --sig "run(string)" tools/fixtures/voter-set.json
contract ExportRoot is Script {
    function run(string calldata path) external {
        string memory json = vm.readFile(path);
        uint256 count = vm.parseJsonUint(json, ".count");
        bytes32[] memory commitments = new bytes32[](count);
        for (uint256 i = 0; i < count; ++i) {
            commitments[i] =
                vm.parseJsonBytes32(json, string.concat(".voters[", vm.toString(i), "].commitment"));
        }
        MerkleWrapper wrapper = new MerkleWrapper();
        bytes32 root = wrapper.computeRoot(commitments);
        console.log("voters:");
        console.logUint(count);
        console.log("root:");
        console.logBytes32(root);
    }
}
