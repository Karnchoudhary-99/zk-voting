// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title Merkle — Merkle root computation and membership proofs
/// @notice The election's `voterRoot` is the Merkle root of the registered
///   identity commitments (see `Identity.computeCommitment`). The circuit
///   proves membership of the voter's commitment in this root, so the
///   root is the link between the registration set and the ballot proof.
///
///   Pairs are hashed in sorted order (the smaller element first), so a
///   membership proof never needs to say whether a sibling sat on the
///   left or the right — the verifier just sorts each pair. An odd leaf
///   is duplicated to complete the last pair, matching the standard
///   construction. The root still depends on the leaves' order (as in
///   any Merkle tree): the authority must build it from the commitments
///   in registration order.
///
///   This is an on-chain helper for tests, tooling and the demo; the
///   authority normally computes the root off-chain and passes it to
///   `ZkVoting.createElection`.
library Merkle {
    /// @notice Compute the Merkle root of a leaf set.
    /// @param leaves The leaves (identity commitments).
    /// @return root The Merkle root, or `bytes32(0)` for an empty set.
    function computeRoot(bytes32[] memory leaves) internal pure returns (bytes32 root) {
        uint256 count = leaves.length;
        if (count == 0) return bytes32(0);
        if (count == 1) return leaves[0];
        bytes32[] memory level = leaves;
        while (level.length > 1) {
            level = _nextLevel(level);
        }
        return level[0];
    }

    /// @notice Verify that a leaf belongs to a root via a proof path.
    /// @param root The expected Merkle root.
    /// @param leaf The leaf to prove.
    /// @param proof The sibling hashes from leaf to root.
    /// @return valid True when the proof reconstructs the root.
    function verifyProof(bytes32 root, bytes32 leaf, bytes32[] memory proof) internal pure returns (bool valid) {
        bytes32 current = leaf;
        for (uint256 i = 0; i < proof.length; ++i) {
            current = _hashPair(current, proof[i]);
        }
        return current == root;
    }

    /// @notice Hash one pair of nodes, smaller element first.
    function _hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// @notice Reduce one tree level to its parents.
    function _nextLevel(bytes32[] memory level) internal pure returns (bytes32[] memory next) {
        uint256 count = level.length;
        uint256 parentCount = (count + 1) / 2;
        next = new bytes32[](parentCount);
        for (uint256 i = 0; i < parentCount; ++i) {
            bytes32 left = level[2 * i];
            bytes32 right = 2 * i + 1 < count ? level[2 * i + 1] : left;
            next[i] = _hashPair(left, right);
        }
    }
}
