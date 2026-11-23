// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";

/// @notice Tests for the identity commitment and nullifier scheme.
contract IdentityTest is Test {
    uint256 internal constant SECRET = 0xA11CE;
    uint256 internal constant NULLIFIER_SECRET = 0xB0B;
    uint256 internal constant ELECTION_ID = 1;

    function test_commitmentIsDeterministic() public pure {
        bytes32 first = Identity.computeCommitment(SECRET, NULLIFIER_SECRET);
        bytes32 second = Identity.computeCommitment(SECRET, NULLIFIER_SECRET);
        assertEq(first, second);
    }

    function test_commitmentChangesWithEitherSecret() public pure {
        bytes32 base = Identity.computeCommitment(SECRET, NULLIFIER_SECRET);
        assertTrue(Identity.computeCommitment(SECRET + 1, NULLIFIER_SECRET) != base);
        assertTrue(Identity.computeCommitment(SECRET, NULLIFIER_SECRET + 1) != base);
        assertTrue(Identity.computeCommitment(SECRET + 1, NULLIFIER_SECRET + 1) != base);
    }

    function test_matchesCommitment() public pure {
        bytes32 commitment = Identity.computeCommitment(SECRET, NULLIFIER_SECRET);
        assertTrue(Identity.matchesCommitment(commitment, SECRET, NULLIFIER_SECRET));
        assertFalse(Identity.matchesCommitment(commitment, SECRET + 1, NULLIFIER_SECRET));
        assertFalse(Identity.matchesCommitment(commitment, SECRET, NULLIFIER_SECRET + 1));
    }

    function test_nullifierIsDeterministicPerElection() public pure {
        bytes32 first = Identity.computeNullifier(NULLIFIER_SECRET, ELECTION_ID);
        bytes32 second = Identity.computeNullifier(NULLIFIER_SECRET, ELECTION_ID);
        assertEq(first, second);
    }

    function test_nullifierDiffersAcrossElections() public pure {
        bytes32 electionOne = Identity.computeNullifier(NULLIFIER_SECRET, 1);
        bytes32 electionTwo = Identity.computeNullifier(NULLIFIER_SECRET, 2);
        assertTrue(electionOne != electionTwo);
    }

    function test_nullifierDiffersAcrossIdentities() public pure {
        bytes32 first = Identity.computeNullifier(NULLIFIER_SECRET, ELECTION_ID);
        bytes32 second = Identity.computeNullifier(NULLIFIER_SECRET + 1, ELECTION_ID);
        assertTrue(first != second);
    }

    function test_nullifierIsNotTheCommitment() public pure {
        // A ballot's nullifier must not leak the registered commitment:
        // knowing the nullifier must not reveal which commitment voted.
        bytes32 commitment = Identity.computeCommitment(SECRET, NULLIFIER_SECRET);
        bytes32 nullifier = Identity.computeNullifier(NULLIFIER_SECRET, ELECTION_ID);
        assertTrue(nullifier != commitment);
    }

    function test_commitmentIsNotReversibleFromNullifier() public pure {
        // The nullifier is derived from the nullifier secret only; the
        // commitment additionally binds the identity secret, so the two
        // values are independent preimages of the hash.
        bytes32 commitment = Identity.computeCommitment(SECRET, NULLIFIER_SECRET);
        bytes32 nullifier = Identity.computeNullifier(NULLIFIER_SECRET, ELECTION_ID);
        assertTrue(keccak256(abi.encode(commitment)) != nullifier);
        assertTrue(keccak256(abi.encode(nullifier)) != commitment);
    }
}
