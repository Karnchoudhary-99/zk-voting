// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title CreateElection — create an election from environment variables
/// @notice The operator-side companion to `Deploy.s.sol`: instead of
///   hard-coding an election in a script, read it from the environment
///   — usually the output of `tools/voter_tool.py plan-election`,
///   which computes the voter root and the window for you.
///
///   Required env:
///     TITLE        — election title, e.g. "Best Mars Rover"
///     CHOICES      — comma-separated choices, no spaces after the
///                   commas, e.g. "Red Rover,Blue Rover"
///     VOTER_ROOT   — 0x hex Merkle root of the voter set (weighted
///                   leaves for a weighted election — see
///                   `plan-election --mode weighted`)
///     VOTING_START — unix timestamp the window opens
///     VOTING_END   — unix timestamp the window closes
///   Optional env:
///     MODE        — single (default), approval, ranked or weighted
///     REGISTRATION_DEADLINE — unix timestamp (default: VOTING_START)
///     VERIFIER    — 0x address of the verifier to pin (default:
///                   address(0), the contract-wide default)
///     ZKVOTING    — 0x address of a deployed ZkVoting contract; when
///                   unset the script deploys a fresh system (with a
///                   MockVerifier, for demos and dry runs) and creates
///                   the election on it.
///
///   Usage (simulation — no broadcast, nothing leaves the machine):
///     TITLE="Best Mars Rover" CHOICES="Red Rover,Blue Rover" \
///       VOTER_ROOT=0x... VOTING_START=1795000000 VOTING_END=1795086400 \
///       forge script script/CreateElection.s.sol
///   With `--broadcast` (and a funded `--private-key`) the same
///   command creates the election on a live network.
///
///   The contract itself validates the inputs (choice count 2-16,
///   non-zero root, a window that opens after registration closes
///   and ends in the future) and reverts with a named error when
///   one is wrong — the script adds no second layer of checks.
contract CreateElection is Script {
    function run() external {
        string memory title = vm.envString("TITLE");
        string[] memory choices = _splitChoices(vm.envString("CHOICES"));
        bytes32 voterRoot = vm.envBytes32("VOTER_ROOT");
        uint256 votingStart = vm.envUint("VOTING_START");
        uint256 votingEnd = vm.envUint("VOTING_END");
        uint256 registrationDeadline = vm.envOr("REGISTRATION_DEADLINE", votingStart);
        address verifierAddress = vm.envOr("VERIFIER", address(0));
        address zkVotingAddress = vm.envOr("ZKVOTING", address(0));
        string memory mode = vm.envOr("MODE", string("single"));

        require(voterRoot != bytes32(0), "CreateElection: VOTER_ROOT is zero");
        ZkVoting.VotingMode parsed = _parseMode(mode);

        vm.startBroadcast();
        ZkVoting voting;
        if (zkVotingAddress == address(0)) {
            // No deployment given: stand up a fresh system (MockVerifier,
            // so this also works as a dry run without a real circuit).
            new VoterRegistry();
            NullifierRegistry nullifiers = new NullifierRegistry();
            MockVerifier verifier = new MockVerifier();
            voting = new ZkVoting(verifier, nullifiers);
            nullifiers.transferOwnership(address(voting));
            console.log("deployed fresh ZkVoting:", address(voting));
        } else {
            voting = ZkVoting(zkVotingAddress);
        }

        uint256 electionId;
        if (parsed == ZkVoting.VotingMode.Weighted) {
            electionId = voting.createWeightedElection(
                title, choices, voterRoot, IVerifier(verifierAddress), registrationDeadline, votingStart, votingEnd
            );
        } else if (parsed == ZkVoting.VotingMode.Ranked) {
            electionId = voting.createRankedElection(
                title, choices, voterRoot, IVerifier(verifierAddress), registrationDeadline, votingStart, votingEnd
            );
        } else if (parsed == ZkVoting.VotingMode.Approval) {
            electionId = voting.createApprovalElection(
                title, choices, voterRoot, IVerifier(verifierAddress), registrationDeadline, votingStart, votingEnd
            );
        } else {
            electionId = voting.createElection(
                title, choices, voterRoot, IVerifier(verifierAddress), registrationDeadline, votingStart, votingEnd
            );
        }
        console.log("election created:     ", electionId);
        console.log("mode:                 ", mode);
        console.log("voter root:           ");
        console.logBytes32(voterRoot);
        console.log("voting window:        ", votingStart, "->", votingEnd);
        vm.stopBroadcast();
    }

    /// @notice Parse MODE into the enum; reverts on an unknown mode.
    function _parseMode(string memory mode) internal pure returns (ZkVoting.VotingMode) {
        bytes32 hash = keccak256(bytes(mode));
        if (hash == keccak256("single")) return ZkVoting.VotingMode.Single;
        if (hash == keccak256("approval")) return ZkVoting.VotingMode.Approval;
        if (hash == keccak256("ranked")) return ZkVoting.VotingMode.Ranked;
        if (hash == keccak256("weighted")) return ZkVoting.VotingMode.Weighted;
        revert("CreateElection: unknown MODE (single|approval|ranked|weighted)");
    }

    /// @notice Split a comma-separated string into its parts.
    /// @dev No trimming: "Red Rover,Blue Rover" splits cleanly, but
    ///   "Red Rover, Blue Rover" would keep the leading space — the
    ///   runbook and `plan-election` both join without spaces.
    function _splitChoices(string memory joined) internal pure returns (string[] memory choices) {
        bytes memory raw = bytes(joined);
        uint256 count = 1;
        for (uint256 i = 0; i < raw.length; ++i) {
            if (raw[i] == ",") ++count;
        }
        choices = new string[](count);
        uint256 start = 0;
        uint256 index = 0;
        for (uint256 i = 0; i <= raw.length; ++i) {
            if (i == raw.length || raw[i] == ",") {
                uint256 len = i - start;
                bytes memory part = new bytes(len);
                for (uint256 j = 0; j < len; ++j) {
                    part[j] = raw[start + j];
                }
                choices[index] = string(part);
                ++index;
                start = i + 1;
            }
        }
    }
}
