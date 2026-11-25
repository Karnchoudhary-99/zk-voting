# Gas report — ZK Voting

Measured with Foundry (solc 0.8.24, optimizer on, 200 runs) on
2026-11-25. Sources: `forge snapshot` (`.gas-snapshot`),
`forge build --sizes`, `forge script script/Deploy.s.sol`
(full deployment, no broadcast).

## Contract sizes (EIP-170 limit: 24,576 bytes runtime)

| Contract | Runtime (B) | Initcode (B) | Runtime margin (B) |
| --- | --- | --- | --- |
| ZkVoting | 13,625 | 13,953 | 10,951 |
| Groth16Verifier | 2,814 | 3,932 | 21,762 |
| VoterRegistry | 1,552 | 1,643 | 23,024 |
| MockVerifier | 1,310 | 1,419 | 23,266 |
| NullifierRegistry | 853 | 944 | 23,723 |
| MerkleWrapper (script-only) | 1,224 | 1,253 | 23,352 |
| Identity (library) | 85 | 135 | 24,491 |
| Merkle (library) | 85 | 135 | 24,491 |

Every contract deploys comfortably under the EIP-170 limit — unlike
project #36 (Freelance Reputation Protocol), which exceeded it at
45,222 bytes. No splitting or proxy work is needed here.

## Deployment

`forge script script/Deploy.s.sol` deploys the full system
(VoterRegistry + NullifierRegistry + Groth16Verifier + ZkVoting,
plus the nullifier-ownership transfer to ZkVoting) for
**4,646,720 gas** in one script run. (`ZkVoting` grew by 945 bytes
of runtime with the results-attestation storage and hash; deployment
is up ~190k gas from the pre-attestation 4,457,202.)

## Happy-path calls

The `.gas-snapshot` figures are whole-test totals (fixture setup
included), so treat them as upper bounds on the call itself:

| Flow | Snapshot test | Gas (test total) |
| --- | --- | --- |
| Create election | `test_createElectionStoresFields` | 275,011 |
| Cast a ballot (MockVerifier) | `test_castVoteTalliesAndSpendsNullifier` | 485,525 |
| Finalize (3 ballots, winner picked) | `test_finalizePicksWinner` | 605,538 |
| Double-vote rejection | `test_castVoteRejectsDoubleVote` | 507,198 |
| Cancel an election (1 ballot, then blocked vote + finalize) | `test_cancelElectionBlocksVotesAndFinalize` | 521,854 |
| Extend the voting window | `test_extendVotingWindowMovesEndLater` | 493,966 |
| Swap an election's verifier before it opens | `test_setElectionVerifierBeforeOpen` | 701,177 |
| Pin an explicit verifier + ballot | `test_createElectionPinsExplicitVerifier` | 897,602 |
| Set a quorum before the window opens | `test_setQuorumStoresAndEmits` | 273,224 |
| Finalize below quorum (reverts, 1 of 2 ballots) | `test_finalizeRejectsBelowQuorum` | 506,350 |
| Create approval election | `test_createApprovalElectionPinsMode` | 541,084 |
| Cast an approval ballot (MockVerifier) | `test_castApprovalVoteTalliesEachApprovedChoice` | 551,310 |
| Finalize approval election (3 ballots) | `test_approvalFinalizeWinnerIsMostApprovals` | 675,892 |
| Create ranked election | `test_createRankedElectionPinsMode` | 541,128 |
| Cast a ranked ballot (MockVerifier) | `test_castRankedVoteScoresBordaPoints` | 597,689 |
| Finalize ranked election (3 ballots) | `test_rankedFinalizeWinnerIsHighestBordaScore` | 771,642 |
| Instant-runoff winner (5 ballots, 2 rounds) | `test_irvCanDisagreeWithBorda` | 885,117 |
| Create weighted election | `test_createWeightedElectionPinsMode` | 541,129 |
| Cast a weighted ballot (MockVerifier) | `test_castWeightedVoteTalliesByWeight` | 638,357 |
| Weighted winner by weight, not ballots | `test_weightedWinnerIsHighestWeightNotMostBallots` | 1,061,121 |
| Quorum counts ballots, not weight | `test_quorumCountsBallotsNotWeight` | 1,037,763 |
| Fix an election's voter root before it opens | `test_fixRootBeforeOpenUpdatesRoot` | 275,502 |
| Attest a finalized result (2 ballots, hash stored) | `test_attestStoresHashOfFinalizedResult` | 631,709 |
| Ballot after a root fix verifies against the new root | `test_ballotAfterFixVerifiesAgainstNewRoot` | 488,718 |
| Register a voter | `test_registerMarksVoterRegistered` | 85,074 |
| Spend a nullifier | `test_spendMarksNullifierSpent` | 62,891 |

## Invariant fuzz cost

`ZkVotingInvariantsTest`: 16 invariants, 256 runs x depth 100
(25,600 handler calls per invariant, 0 reverts). Full suite runs in
~80s locally; the invariant suite dominates that time, as expected
for stateful fuzzing.

## Notes / honest limitations

- The snapshot lists `test_groth16RejectsOffCurveProof` at
  ~1,040,431,432 gas. That is a test-harness measurement artifact of
  the pairing precompile on an off-curve point in a reverting call —
  no real transaction pays it, and the call reverts before any state
  change. It is not a deployment or usage cost.
- Ballot gas above is measured against `MockVerifier` (accepts
  instantly). A ballot against the real `Groth16Verifier` pays the
  `ecPairing` precompile on top — see
  `test_groth16RejectsGarbageProof` (291,252 gas, whole-test total)
  for the order of magnitude of a pairing check.
- `castVote` writes two fresh storage slots on the first ballot of
  an election (tally + nullifier); repeat ballots in the same
  election are cheaper because the tally slot is already warm.
