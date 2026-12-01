// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title Identity — identity commitment and nullifier scheme for ZK voting
/// @notice Semaphore-style identity scheme, simplified for on-chain use:
///   a voter holds two secrets off-chain — a random `secret` and a random
///   `nullifierSecret` — and publishes only the commitment:
///
///     commitment = keccak256(secret, nullifierSecret)
///
///   The commitment is what gets registered on-chain. It reveals nothing
///   about either secret, and two commitments from the same voter are
///   unlinkable as long as fresh secrets are used per election.
///
///   A ballot carries a *nullifier* derived from the nullifier secret and
///   the election id:
///
///     nullifier = keccak256(nullifierSecret, electionId)
///
///   The nullifier is deterministic per (identity, election): casting a
///   second ballot with the same identity reuses the same nullifier, so the
///   on-chain nullifier registry rejects the replay — without ever learning
///   which registered commitment the ballot came from. Different elections
///   produce different nullifiers, so votes across elections stay unlinkable.
///
///   A weighted election gives each voter a voting weight (a token balance,
///   a stake, a share count): the leaf that goes into the election's voter
///   root binds the commitment to its weight:
///
///     weightedLeaf = keccak256(commitment, weight)
///
///   The circuit proves the voter's leaf is in the root and that the
///   ballot's weight is the weight bound into that leaf, so a voter can
///   never claim a larger weight than the authority registered for them —
///   while the weight itself stays hidden behind the leaf, like the
///   commitment. The authority publishes the (commitment, weight) pairs
///   off-chain so anyone can recompute the root and audit the weights;
///   a weight is only as trustworthy as that published voter set.
///
/// @dev Honest limitation: this uses keccak256, which is cheap on-chain but
///   expensive inside a SNARK circuit. A production deployment would use a
///   SNARK-friendly hash (Poseidon / MiMC) so the exact same computation runs
///   inside the zero-knowledge circuit and on-chain. The scheme's structure
///   (commitment + per-election nullifier) is unchanged by that swap — only
///   the hash function changes.
library Identity {
    /// @notice Compute the identity commitment for a pair of secrets.
    /// @param secret The voter's private identity secret.
    /// @param nullifierSecret The voter's private nullifier secret.
    /// @return commitment The public identity commitment to register.
    function computeCommitment(uint256 secret, uint256 nullifierSecret) internal pure returns (bytes32 commitment) {
        return keccak256(abi.encode(secret, nullifierSecret));
    }

    /// @notice Compute the ballot nullifier for an election.
    /// @dev Deterministic per (nullifierSecret, electionId): the same identity
    ///   voting twice in the same election produces the same nullifier.
    /// @param nullifierSecret The voter's private nullifier secret.
    /// @param electionId The election the ballot belongs to.
    /// @return nullifier The public nullifier to publish with the ballot.
    function computeNullifier(uint256 nullifierSecret, uint256 electionId) internal pure returns (bytes32 nullifier) {
        return keccak256(abi.encode(nullifierSecret, electionId));
    }

    /// @notice Compute the weighted leaf for a voter in a weighted election.
    /// @dev The leaf binds the commitment to its weight, so the voter root
    ///   of a weighted election is a Merkle root over these leaves, not
    ///   over the bare commitments. The circuit proves the voter's leaf is
    ///   in the root and that the ballot's weight matches the leaf's weight.
    ///   A weight of 0 is meaningless (the ballot would count for nothing)
    ///   and is rejected by `ZkVoting.castWeightedVote`, not here.
    /// @param commitment The voter's registered identity commitment.
    /// @param weight The voter's voting weight in this election.
    /// @return leaf The weighted leaf to put in the voter root.
    function computeWeightedLeaf(bytes32 commitment, uint256 weight) internal pure returns (bytes32 leaf) {
        return keccak256(abi.encode(commitment, weight));
    }

    /// @notice Check whether a commitment matches a pair of secrets.
    /// @dev Convenience helper for off-chain tooling and tests; the contract
    ///   itself never sees the secrets.
    function matchesCommitment(bytes32 commitment, uint256 secret, uint256 nullifierSecret)
        internal
        pure
        returns (bool)
    {
        return computeCommitment(secret, nullifierSecret) == commitment;
    }
}
