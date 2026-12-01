// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title IVerifier — interface for zero-knowledge proof verification
/// @notice A ballot's proof is verified through this interface so the
///   voting contract never depends on one proving system. The production
///   verifier is `Groth16Verifier` (Groth16 over alt_bn128); tests and
///   the demo use `MockVerifier`, a test double with a configurable
///   accept/reject switch.
///
///   Proof layout follows the Groth16 convention: `a` is a G1 point,
///   `b` a G2 point, `c` a G1 point, and `input` the public inputs.
///   For this project the public inputs are, in order:
///
///     [ voterRoot, nullifier, electionId, payload ]
///
///   where `voterRoot` is the Merkle root of the registered identity
///   commitments for the election, `nullifier` the ballot's nullifier,
///   `electionId` the election, and `payload` the statement being
///   proved — the choice for a single ballot, the approval bitmask
///   for an approval ballot, the packed ranking for a ranked ballot,
///   the bound (choice, weight) value for a weighted ballot, the
///   delegate's commitment for a delegation, the bound (choice,
///   delegate) value for a delegated ballot, or zero for a
///   delegation revocation. The circuit proves: the voter knows
///   secrets for a commitment inside the root, the nullifier is
///   derived from those secrets and the election id, and the vote
///   is for the stated payload — without revealing which commitment
///   voted.
interface IVerifier {
    /// @notice Verify a Groth16 proof against its public inputs.
    /// @param a The proof's G1 point A.
    /// @param b The proof's G2 point B.
    /// @param c The proof's G1 point C.
    /// @param input The public inputs (see the layout above).
    /// @return valid True when the proof verifies, false otherwise.
    ///   Implementations must return false — not revert — for a
    ///   well-formed proof that simply does not verify, so callers can
    ///   turn a bad proof into a clean `InvalidProof` revert.
    /// @dev Declared without `view` so test doubles may record the calls
    ///   they receive; real verifiers (Groth16Verifier) implement it as
    ///   `view`.
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[] calldata input
    ) external returns (bool valid);
}
