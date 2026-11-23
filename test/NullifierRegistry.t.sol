// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {Ownable} from "../src/Ownable.sol";
import {Identity} from "../src/Identity.sol";

/// @notice Tests for the spent-nullifier registry (double-vote protection).
contract NullifierRegistryTest is Test {
    NullifierRegistry internal registry;
    address internal stranger = address(0xBEEF);

    bytes32 internal nullifier = Identity.computeNullifier(0xB0B, 1);

    event NullifierSpent(uint256 indexed electionId, bytes32 indexed nullifier);

    function setUp() public {
        registry = new NullifierRegistry();
    }

    function test_ownerIsDeployer() public view {
        assertEq(registry.owner(), address(this));
    }

    function test_spendMarksNullifierSpent() public {
        vm.expectEmit(true, true, false, true, address(registry));
        emit NullifierSpent(1, nullifier);
        registry.spendNullifier(1, nullifier);

        assertTrue(registry.isSpent(1, nullifier));
        assertEq(registry.spentCount(1), 1);
    }

    function test_spendRejectsDoubleSpend() public {
        registry.spendNullifier(1, nullifier);
        vm.expectRevert(abi.encodeWithSelector(NullifierRegistry.NullifierAlreadySpent.selector, 1, nullifier));
        registry.spendNullifier(1, nullifier);
        assertEq(registry.spentCount(1), 1);
    }

    function test_spendRejectsZeroNullifier() public {
        vm.expectRevert(NullifierRegistry.ZeroNullifier.selector);
        registry.spendNullifier(1, bytes32(0));
    }

    function test_spendRejectsNonOwner() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        registry.spendNullifier(1, nullifier);
    }

    function test_sameNullifierValidInDifferentElection() public {
        // Per-election scoping: one identity voting in two elections
        // produces different nullifiers in practice, but even an identical
        // nullifier value must not collide across elections.
        registry.spendNullifier(1, nullifier);
        registry.spendNullifier(2, nullifier);

        assertTrue(registry.isSpent(1, nullifier));
        assertTrue(registry.isSpent(2, nullifier));
        assertEq(registry.spentCount(1), 1);
        assertEq(registry.spentCount(2), 1);
    }

    function test_spentCountTracksMultipleBallots() public {
        registry.spendNullifier(1, Identity.computeNullifier(1, 1));
        registry.spendNullifier(1, Identity.computeNullifier(2, 1));
        registry.spendNullifier(1, Identity.computeNullifier(3, 1));
        assertEq(registry.spentCount(1), 3);
        assertEq(registry.spentCount(2), 0);
    }

    function test_ownershipTransferMovesSpendRights() public {
        // The deployer hands the registry to the voting contract; after
        // transfer the deployer can no longer spend nullifiers.
        address votingContract = address(0xA11CE);
        registry.transferOwnership(votingContract);
        assertEq(registry.owner(), votingContract);

        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, address(this)));
        registry.spendNullifier(1, nullifier);

        vm.prank(votingContract);
        registry.spendNullifier(1, nullifier);
        assertTrue(registry.isSpent(1, nullifier));
    }

    function test_transferOwnershipRejectsZeroAddress() public {
        vm.expectRevert(Ownable.ZeroAddress.selector);
        registry.transferOwnership(address(0));
    }
}
