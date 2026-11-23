// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {Ownable} from "../src/Ownable.sol";
import {Identity} from "../src/Identity.sol";

/// @notice Tests for the voter commitment registry.
contract VoterRegistryTest is Test {
    VoterRegistry internal registry;
    address internal stranger = address(0xBEEF);

    bytes32 internal commitmentA = Identity.computeCommitment(1, 11);
    bytes32 internal commitmentB = Identity.computeCommitment(2, 22);
    bytes32 internal commitmentC = Identity.computeCommitment(3, 33);

    event VoterRegistered(bytes32 indexed commitment);
    event VoterRevoked(bytes32 indexed commitment);

    function setUp() public {
        registry = new VoterRegistry();
    }

    function test_ownerIsDeployer() public view {
        assertEq(registry.owner(), address(this));
    }

    function test_registerMarksVoterRegistered() public {
        vm.expectEmit(true, false, false, true, address(registry));
        emit VoterRegistered(commitmentA);
        registry.register(commitmentA);

        assertTrue(registry.isRegistered(commitmentA));
        assertEq(registry.registeredCount(), 1);
        assertEq(registry.commitmentAt(0), commitmentA);
    }

    function test_registerRejectsZeroCommitment() public {
        vm.expectRevert(VoterRegistry.ZeroCommitment.selector);
        registry.register(bytes32(0));
    }

    function test_registerRejectsDuplicate() public {
        registry.register(commitmentA);
        vm.expectRevert(abi.encodeWithSelector(VoterRegistry.AlreadyRegistered.selector, commitmentA));
        registry.register(commitmentA);
    }

    function test_registerRejectsNonOwner() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        registry.register(commitmentA);
    }

    function test_registerBatchRegistersAll() public {
        bytes32[] memory batch = new bytes32[](3);
        batch[0] = commitmentA;
        batch[1] = commitmentB;
        batch[2] = commitmentC;
        registry.registerBatch(batch);

        assertEq(registry.registeredCount(), 3);
        assertTrue(registry.isRegistered(commitmentA));
        assertTrue(registry.isRegistered(commitmentB));
        assertTrue(registry.isRegistered(commitmentC));
        assertEq(registry.commitmentAt(2), commitmentC);
    }

    function test_registerBatchIsAllOrNothing() public {
        registry.register(commitmentA);
        bytes32[] memory batch = new bytes32[](2);
        batch[0] = commitmentB;
        batch[1] = commitmentA; // duplicate: whole batch must revert
        vm.expectRevert(abi.encodeWithSelector(VoterRegistry.AlreadyRegistered.selector, commitmentA));
        registry.registerBatch(batch);

        assertEq(registry.registeredCount(), 1);
        assertFalse(registry.isRegistered(commitmentB));
    }

    function test_registerBatchRejectsZeroInsideBatch() public {
        bytes32[] memory batch = new bytes32[](2);
        batch[0] = commitmentA;
        batch[1] = bytes32(0);
        vm.expectRevert(VoterRegistry.ZeroCommitment.selector);
        registry.registerBatch(batch);
        assertEq(registry.registeredCount(), 0);
    }

    function test_revokeRemovesCommitment() public {
        registry.register(commitmentA);
        registry.register(commitmentB);
        vm.expectEmit(true, false, false, true, address(registry));
        emit VoterRevoked(commitmentA);
        registry.revoke(commitmentA);

        assertFalse(registry.isRegistered(commitmentA));
        assertTrue(registry.isRegistered(commitmentB));
        assertEq(registry.registeredCount(), 1);
        // Swap-and-pop: B moved into slot 0.
        assertEq(registry.commitmentAt(0), commitmentB);
    }

    function test_revokeLastCommitmentKeepsOrder() public {
        registry.register(commitmentA);
        registry.register(commitmentB);
        registry.revoke(commitmentB);
        assertEq(registry.registeredCount(), 1);
        assertEq(registry.commitmentAt(0), commitmentA);
    }

    function test_revokeRejectsUnknownCommitment() public {
        vm.expectRevert(abi.encodeWithSelector(VoterRegistry.NotRegistered.selector, commitmentA));
        registry.revoke(commitmentA);
    }

    function test_revokeRejectsNonOwner() public {
        registry.register(commitmentA);
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        registry.revoke(commitmentA);
    }

    function test_reregisterAfterRevokeWorks() public {
        registry.register(commitmentA);
        registry.revoke(commitmentA);
        registry.register(commitmentA);
        assertTrue(registry.isRegistered(commitmentA));
        assertEq(registry.registeredCount(), 1);
    }
}
