// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {ZkVoting} from "../src/ZkVoting.sol";

/// @title ResultsJson — build election-results JSON from on-chain reads
/// @notice Produces the exact JSON shape the off-chain auditor expects
///   (`tools/voter_tool.py audit-results`): election id, title, choices,
///   voter root, tallies, total, winner, quorum, registered-voter
///   count, mode, attestation, ballot-chain head, finalized and
///   cancelled flags.
///   The ballots file is built separately with `ballotsJson`, from the
///   nullifiers + choices the operator collected off `BallotCast`
///   events — ballots are events, not contract storage, so no contract
///   can list them.
///
///   The export carries the voting mode (the `VotingMode` enum value)
///   and the stored results attestation (`ZkVoting.attestationOf`,
///   `0x000...0` when the election has not been attested yet), so the
///   auditor can recompute the attestation hash from the exported
///   fields and check it against the on-chain anchor without a
///   second read. It also carries the ballot-chain head
///   (`ZkVoting.ballotChainHeadOf`) so the auditor's eleventh check
///   can recompute the chain from the ballot list and compare — a
///   head of `0x000...0` means no ballot has been cast yet (the
///   genesis is never zero, so a zero head is unambiguous).
///
///   Used by `script/ExportResults.s.sol` (operator export) and by
///   `test/ExportResults.t.sol` (end-to-end check that the export the
///   auditor reads is the export the chain actually holds).
library ResultsJson {
    bytes16 internal constant HEX_ALPHABET = "0123456789abcdef";

    /// @notice JSON for one election, read live from `voting`.
    /// @dev The export also carries the declared registered-voter
    ///   count (`ZkVoting.registeredVoterCountOf`), so the auditor's
    ///   twelfth check can compare it against the voter set it holds
    ///   — a count that disagrees with the set is the signal the
    ///   authority's declaration was wrong.
    function electionResultsJson(ZkVoting voting, uint256 electionId) internal view returns (string memory) {
        (
            string memory title,
            string[] memory choices,
            bytes32 voterRoot,,,,
            bool finalized,
            bool cancelled,
            uint256[] memory tallies,
            uint256 totalVotes
        ) = voting.getElection(electionId);
        (,, uint256 winningChoice,) = voting.results(electionId);

        string memory json = string.concat(
            "{\"election_id\":", _uintToString(electionId), ",\"title\":\"", _escapeJson(title), "\",\"choices\":["
        );
        for (uint256 i = 0; i < choices.length; ++i) {
            if (i > 0) json = string.concat(json, ",");
            json = string.concat(json, "\"", _escapeJson(choices[i]), "\"");
        }
        json = string.concat(json, "],\"voter_root\":\"", _bytes32ToHex(voterRoot), "\",\"tallies\":[");
        for (uint256 i = 0; i < tallies.length; ++i) {
            if (i > 0) json = string.concat(json, ",");
            json = string.concat(json, _uintToString(tallies[i]));
        }
        json = string.concat(json, _resultsTail(voting, electionId, totalVotes, winningChoice, finalized, cancelled));
        return json;
    }

    /// @notice Tail of the results JSON: total, winner, quorum,
    ///   registered-voter count, mode, attestation, flags.
    /// @dev Split out of `electionResultsJson`: building the whole
    ///   object in one function overflows the EVM stack (the same
    ///   16-slot limit behind the `getElection` note in ZkVoting).
    ///   The quorum, mode and attestation are read here, not by the
    ///   caller, for the same reason — an inline external call tips
    ///   the caller over. The tail is built in two concats for the
    ///   same reason: one concat holding every field at once overflows.
    function _resultsTail(
        ZkVoting voting,
        uint256 electionId,
        uint256 totalVotes,
        uint256 winningChoice,
        bool finalized,
        bool cancelled
    ) internal view returns (string memory) {
        string memory tail = string.concat(
            "],\"total_votes\":",
            _uintToString(totalVotes),
            ",\"winning_choice\":",
            _uintToString(winningChoice),
            ",\"quorum\":",
            _uintToString(voting.quorumOf(electionId)),
            ",\"registered_voters\":",
            _uintToString(voting.registeredVoterCountOf(electionId)),
            ",\"finalized\":",
            finalized ? "true" : "false",
            ",\"cancelled\":",
            cancelled ? "true" : "false"
        );
        return string.concat(
            tail,
            ",\"mode\":",
            _uintToString(uint256(uint8(voting.electionMode(electionId)))),
            ",\"attestation\":\"",
            _bytes32ToHex(voting.attestationOf(electionId)),
            "\",\"ballot_chain_head\":\"",
            _bytes32ToHex(voting.ballotChainHeadOf(electionId)),
            "\"}"
        );
    }

    /// @notice JSON for a ballot list: `{"ballots": [{"nullifier", "choice"}]}`.
    function ballotsJson(bytes32[] memory nullifiers, uint256[] memory choices) internal pure returns (string memory) {
        require(nullifiers.length == choices.length, "ResultsJson: length mismatch");
        string memory json = "{\"ballots\":[";
        for (uint256 i = 0; i < nullifiers.length; ++i) {
            if (i > 0) json = string.concat(json, ",");
            json = string.concat(
                json,
                "{\"nullifier\":\"",
                _bytes32ToHex(nullifiers[i]),
                "\",\"choice\":",
                _uintToString(choices[i]),
                "}"
            );
        }
        return string.concat(json, "]}");
    }

    /// @notice Decimal string for a uint256 (no vm cheatcodes: usable in scripts).
    function _uintToString(uint256 value) internal pure returns (string memory) {
        if (value == 0) return "0";
        uint256 digits = 0;
        uint256 probe = value;
        while (probe > 0) {
            ++digits;
            probe /= 10;
        }
        bytes memory out = new bytes(digits);
        while (value > 0) {
            out[--digits] = bytes1(uint8(48 + (value % 10)));
            value /= 10;
        }
        return string(out);
    }

    /// @notice Lower-case `0x`-prefixed hex for a bytes32.
    function _bytes32ToHex(bytes32 value) internal pure returns (string memory) {
        bytes memory out = new bytes(66);
        out[0] = "0";
        out[1] = "x";
        for (uint256 i = 0; i < 32; ++i) {
            uint8 b = uint8(value[i]);
            out[2 + 2 * i] = HEX_ALPHABET[b >> 4];
            out[3 + 2 * i] = HEX_ALPHABET[b & 0x0f];
        }
        return string(out);
    }

    /// @notice Escape a string for a JSON string value (quotes, backslash, controls).
    function _escapeJson(string memory value) internal pure returns (string memory) {
        bytes memory raw = bytes(value);
        bytes memory out = new bytes(raw.length * 6);
        uint256 len = 0;
        for (uint256 i = 0; i < raw.length; ++i) {
            uint8 c = uint8(raw[i]);
            if (c == 0x22) {
                out[len++] = 0x5c;
                out[len++] = 0x22;
            } else if (c == 0x5c) {
                out[len++] = 0x5c;
                out[len++] = 0x5c;
            } else if (c == 0x0a) {
                out[len++] = 0x5c;
                out[len++] = 0x6e;
            } else if (c == 0x0d) {
                out[len++] = 0x5c;
                out[len++] = 0x72;
            } else if (c == 0x09) {
                out[len++] = 0x5c;
                out[len++] = 0x74;
            } else if (c < 0x20) {
                out[len++] = 0x5c;
                out[len++] = 0x75;
                out[len++] = 0x30;
                out[len++] = 0x30;
                out[len++] = HEX_ALPHABET[c >> 4];
                out[len++] = HEX_ALPHABET[c & 0x0f];
            } else {
                out[len++] = raw[i];
            }
        }
        bytes memory trimmed = new bytes(len);
        for (uint256 i = 0; i < len; ++i) {
            trimmed[i] = out[i];
        }
        return string(trimmed);
    }
}
