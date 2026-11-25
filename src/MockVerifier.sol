// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IVerifier} from "./IVerifier.sol";
import {Ownable} from "./Ownable.sol";

/// @title MockVerifier — configurable test double for IVerifier
/// @notice Accepts or rejects every proof according to an owner-set flag.
///   Used by the test suite and the demo script to exercise the voting
///   flow end to end without a real circuit. It records the last proof
///   it saw so tests can assert the voting contract passed the right
///   public inputs.
///
/// @dev NEVER deploy this in production: it verifies nothing. Production
///   deployments wire `ZkVoting` to `Groth16Verifier` with the real
///   trusted-setup verifying key.
contract MockVerifier is IVerifier, Ownable {
    bool public accept = true;

    bytes32 public lastVoterRoot;
    bytes32 public lastNullifier;
    uint256 public lastElectionId;
    uint256 public lastChoice;
    uint256 public calls;

    event ProofChecked(bool accepted, uint256 electionId);

    /// @notice Flip the accept/reject switch.
    function setAccept(bool value) external onlyOwner {
        accept = value;
    }

    /// @inheritdoc IVerifier
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[] calldata input)
        external
        returns (bool valid)
    {
        // Public inputs are [voterRoot, nullifier, electionId, choice].
        require(input.length == 4, "MockVerifier: expected 4 public inputs");
        lastVoterRoot = bytes32(input[0]);
        lastNullifier = bytes32(input[1]);
        lastElectionId = input[2];
        lastChoice = input[3];
        unchecked {
            ++calls;
        }
        emit ProofChecked(accept, input[2]);
        return accept;
    }
}
