// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Merkle} from "../src/Merkle.sol";

contract MerkleTest is Test {
    function _leaves(uint256 n) internal pure returns (bytes32[] memory leaves) {
        leaves = new bytes32[](n);
        for (uint256 i = 0; i < n; ++i) {
            leaves[i] = keccak256(abi.encodePacked("leaf", i));
        }
    }

    /// @notice Build a proof path for a leaf by replaying the tree levels.
    function _proofFor(bytes32[] memory leaves, uint256 index) internal pure returns (bytes32[] memory proof) {
        // Depth of a tree with `leaves.length` leaves (ceil log2).
        uint256 depth = 0;
        uint256 size = leaves.length;
        while (size > 1) {
            size = (size + 1) / 2;
            ++depth;
        }
        proof = new bytes32[](depth);
        bytes32[] memory level = leaves;
        uint256 pos = index;
        for (uint256 d = 0; d < depth; ++d) {
            uint256 sibling = pos % 2 == 0 ? pos + 1 : pos - 1;
            proof[d] = sibling < level.length ? level[sibling] : level[pos];
            level = _nextLevel(level);
            pos /= 2;
        }
    }

    function _nextLevel(bytes32[] memory level) internal pure returns (bytes32[] memory next) {
        uint256 count = level.length;
        uint256 parentCount = (count + 1) / 2;
        next = new bytes32[](parentCount);
        for (uint256 i = 0; i < parentCount; ++i) {
            bytes32 left = level[2 * i];
            bytes32 right = 2 * i + 1 < count ? level[2 * i + 1] : left;
            next[i] = left < right ? keccak256(abi.encodePacked(left, right)) : keccak256(abi.encodePacked(right, left));
        }
    }

    function test_emptySetRootsToZero() public pure {
        bytes32[] memory leaves = new bytes32[](0);
        assertEq(Merkle.computeRoot(leaves), bytes32(0));
    }

    function test_singleLeafRootsToItself() public pure {
        bytes32[] memory leaves = _leaves(1);
        assertEq(Merkle.computeRoot(leaves), leaves[0]);
    }

    function test_twoLeafRootIsSortedPairHash() public pure {
        bytes32[] memory leaves = _leaves(2);
        bytes32 expected = leaves[0] < leaves[1]
            ? keccak256(abi.encodePacked(leaves[0], leaves[1]))
            : keccak256(abi.encodePacked(leaves[1], leaves[0]));
        assertEq(Merkle.computeRoot(leaves), expected);
    }

    function test_rootDependsOnLeafOrder() public pure {
        // Sorted-pair hashing makes a *pair* commutative, but the tree
        // still pairs leaves by position, so a shuffled leaf order gives
        // a different root. The authority must build the root from the
        // commitments in registration order.
        bytes32[] memory a = _leaves(5);
        bytes32[] memory b = new bytes32[](5);
        b[0] = a[4];
        b[1] = a[2];
        b[2] = a[0];
        b[3] = a[3];
        b[4] = a[1];
        assertTrue(Merkle.computeRoot(a) != Merkle.computeRoot(b));
    }

    function test_proofVerifiesEveryLeaf() public pure {
        bytes32[] memory leaves = _leaves(7);
        bytes32 root = Merkle.computeRoot(leaves);
        for (uint256 i = 0; i < leaves.length; ++i) {
            assertTrue(Merkle.verifyProof(root, leaves[i], _proofFor(leaves, i)));
        }
    }

    function test_proofRejectsWrongLeaf() public pure {
        bytes32[] memory leaves = _leaves(4);
        bytes32 root = Merkle.computeRoot(leaves);
        bytes32[] memory proof = _proofFor(leaves, 0);
        assertFalse(Merkle.verifyProof(root, keccak256("not a leaf"), proof));
    }

    function test_proofRejectsTamperedSibling() public pure {
        bytes32[] memory leaves = _leaves(4);
        bytes32 root = Merkle.computeRoot(leaves);
        bytes32[] memory proof = _proofFor(leaves, 1);
        proof[0] = keccak256("tampered");
        assertFalse(Merkle.verifyProof(root, leaves[1], proof));
    }
}
