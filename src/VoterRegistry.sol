// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Ownable} from "./Ownable.sol";

/// @title VoterRegistry — the set of registered identity commitments
/// @notice The election authority registers each voter's identity commitment
///   (see `Identity.computeCommitment`) before an election opens. A ballot's
///   zero-knowledge proof later shows membership in this set without
///   revealing *which* commitment cast the ballot.
///
///   The registry is intentionally a plain set for now: a Merkle root over
///   the commitments (the membership structure a real ZK circuit proves
///   against) is added with the election lifecycle, once the root can be
///   maintained incrementally on every registration.
contract VoterRegistry is Ownable {
    /// @notice All registered commitments, in registration order.
    bytes32[] private _commitments;

    /// @notice commitment => index + 1 in `_commitments` (0 = not registered).
    mapping(bytes32 => uint256) private _indexOf;

    event VoterRegistered(bytes32 indexed commitment);
    event VoterRevoked(bytes32 indexed commitment);

    error ZeroCommitment();
    error AlreadyRegistered(bytes32 commitment);
    error NotRegistered(bytes32 commitment);

    /// @notice Register a single identity commitment.
    /// @dev Only the election authority (owner) may register voters.
    function register(bytes32 commitment) public onlyOwner {
        if (commitment == bytes32(0)) revert ZeroCommitment();
        if (_indexOf[commitment] != 0) revert AlreadyRegistered(commitment);
        _commitments.push(commitment);
        _indexOf[commitment] = _commitments.length;
        emit VoterRegistered(commitment);
    }

    /// @notice Register several commitments in one transaction.
    /// @dev Reverts on the first duplicate or zero commitment, so a batch
    ///   is all-or-nothing — a partially registered batch would leave the
    ///   authority unsure which voters made it in.
    function registerBatch(bytes32[] calldata commitments) external onlyOwner {
        uint256 count = commitments.length;
        for (uint256 i = 0; i < count; ++i) {
            register(commitments[i]);
        }
    }

    /// @notice Remove a commitment from the registry.
    /// @dev Swap-and-pop keeps enumeration compact. Revocation is an
    ///   authority action for pre-election corrections (e.g. a commitment
    ///   registered in error); once an election opens, the election
    ///   lifecycle freezes the registry.
    function revoke(bytes32 commitment) external onlyOwner {
        uint256 indexPlusOne = _indexOf[commitment];
        if (indexPlusOne == 0) revert NotRegistered(commitment);
        uint256 index = indexPlusOne - 1;
        uint256 lastIndex = _commitments.length - 1;
        if (index != lastIndex) {
            bytes32 last = _commitments[lastIndex];
            _commitments[index] = last;
            _indexOf[last] = index + 1;
        }
        _commitments.pop();
        delete _indexOf[commitment];
        emit VoterRevoked(commitment);
    }

    /// @notice Whether a commitment is currently registered.
    function isRegistered(bytes32 commitment) external view returns (bool) {
        return _indexOf[commitment] != 0;
    }

    /// @notice Number of registered voters.
    function registeredCount() external view returns (uint256) {
        return _commitments.length;
    }

    /// @notice The commitment registered at a given position.
    function commitmentAt(uint256 index) external view returns (bytes32) {
        return _commitments[index];
    }
}
