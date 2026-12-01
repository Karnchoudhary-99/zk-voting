// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title Ownable — minimal single-owner access control
/// @notice Dependency-free owner pattern shared by the registries.
///   The deployer is the initial owner; ownership can be transferred
///   (e.g. from the deployer to the ZkVoting contract once deployed).
abstract contract Ownable {
    address public owner;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    error NotOwner(address caller);
    error ZeroAddress();

    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        _;
    }

    /// @notice Transfer ownership to a new address.
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }
}
