// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Ownable} from "./Ownable.sol";

/// @title NullifierRegistry — spent-ballot-nullifier tracking
/// @notice Each ballot publishes a nullifier (see `Identity.computeNullifier`).
///   The nullifier is deterministic per (identity, election), so a second
///   ballot from the same identity reuses the same nullifier — and this
///   registry rejects the replay. Because the nullifier is unlinkable to the
///   registered commitment, double-vote protection works without revealing
///   who voted.
///
///   Only the voting contract (owner) may spend nullifiers: the registry is
///   deployed with the deployer as owner and ownership is transferred to the
///   ZkVoting contract once it exists. Nullifiers are scoped per election,
///   so the same identity can vote in different elections without collision.
contract NullifierRegistry is Ownable {
    /// @notice electionId => nullifier => spent.
    mapping(uint256 => mapping(bytes32 => bool)) private _spent;

    /// @notice electionId => number of nullifiers spent in that election.
    mapping(uint256 => uint256) private _spentCount;

    event NullifierSpent(uint256 indexed electionId, bytes32 indexed nullifier);

    error ZeroNullifier();
    error NullifierAlreadySpent(uint256 electionId, bytes32 nullifier);

    /// @notice Mark a nullifier as spent for an election.
    /// @dev Only the voting contract (owner) calls this, after verifying the
    ///   ballot's ZK proof. Reverts if the nullifier was already spent —
    ///   that is the double-vote rejection.
    function spendNullifier(uint256 electionId, bytes32 nullifier) external onlyOwner {
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        if (_spent[electionId][nullifier]) revert NullifierAlreadySpent(electionId, nullifier);
        _spent[electionId][nullifier] = true;
        unchecked {
            ++_spentCount[electionId];
        }
        emit NullifierSpent(electionId, nullifier);
    }

    /// @notice Whether a nullifier has already been spent in an election.
    function isSpent(uint256 electionId, bytes32 nullifier) external view returns (bool) {
        return _spent[electionId][nullifier];
    }

    /// @notice Number of ballots (spent nullifiers) recorded for an election.
    function spentCount(uint256 electionId) external view returns (uint256) {
        return _spentCount[electionId];
    }
}
