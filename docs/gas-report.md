# Gas report — ZK Voting

Measured with Foundry (solc 0.8.24, optimizer on, 200 runs) on
2026-11-24. Sources: `forge snapshot` (`.gas-snapshot`),
`forge build --sizes`, `forge script script/Deploy.s.sol`
(full deployment, no broadcast).

## Contract sizes (EIP-170 limit: 24,576 bytes runtime)

| Contract | Runtime (B) | Initcode (B) | Runtime margin (B) |
| --- | --- | --- | --- |
| ZkVoting | 10,874 | 11,202 | 13,702 |
| Groth16Verifier | 2,814 | 3,932 | 21,762 |
| VoterRegistry | 1,552 | 1,643 | 23,024 |
| MockVerifier | 1,253 | 1,362 | 23,323 |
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
**4,095,033 gas** in one script run. (`ZkVoting` grew by 1,283 bytes
of runtime with weighted voting; deployment is up
~257k gas from the pre-weighted 3,837,750.)

## Happy-path calls

The `.gas-snapshot` figures are whole-test totals (fixture setup
included), so treat them as upper bounds on the call itself:

| Flow | Snapshot test | Gas (test total) |
| --- | --- | --- |
| Create election | `test_createElectionStoresFields` | 274,423 |
| Cast a ballot (MockVerifier) | `test_castVoteTalliesAndSpendsNullifier` | 462,398 |
| Finalize (3 ballots, winner picked) | `test_finalizePicksWinner` | 581,509 |
| Double-vote rejection | `test_castVoteRejectsDoubleVote` | 483,720 |
| Cancel an election (1 ballot, then blocked vote + finalize) | `test_cancelElectionBlocksVotesAndFinalize` | 498,705 |
| Extend the voting window | `test_extendVotingWindowMovesEndLater` | 470,838 |
| Swap an election's verifier before it opens | `test_setElectionVerifierBeforeOpen` | 666,660 |
| Pin an explicit verifier + ballot | `test_createElectionPinsExplicitVerifier` | 840,613 |
| Set a quorum before the window opens | `test_setQuorumStoresAndEmits` | 272,570 |
| Finalize below quorum (reverts, 1 of 2 ballots) | `test_finalizeRejectsBelowQuorum` | 483,268 |
| Create approval election | `test_createApprovalElectionPinsMode` | 541,172 |
| Cast an approval ballot (MockVerifier) | `test_castApprovalVoteTalliesEachApprovedChoice` | 529,123 |
| Finalize approval election (3 ballots) | `test_approvalFinalizeWinnerIsMostApprovals` | 653,264 |
| Create ranked election | `test_createRankedElectionPinsMode` | 541,128 |
| Cast a ranked ballot (MockVerifier) | `test_castRankedVoteScoresBordaPoints` | 531,122 |
| Finalize ranked election (3 ballots) | `test_rankedFinalizeWinnerIsHighestBordaScore` | 659,762 |
| Create weighted election | `test_createWeightedElectionPinsMode` | 541,129 |
| Cast a weighted ballot (MockVerifier) | `test_castWeightedVoteTalliesByWeight` | 615,852 |
| Weighted winner by weight, not ballots | `test_weightedWinnerIsHighestWeightNotMostBallots` | 1,038,310 |
| Quorum counts ballots, not weight | `test_quorumCountsBallotsNotWeight` | 1,015,323 |
| Register a voter | `test_registerMarksVoterRegistered` | 85,074 |
| Spend a nullifier | `test_spendMarksNullifierSpent` | 62,891 |

## Invariant fuzz cost

`ZkVotingInvariantsTest`: 13 invariants, 256 runs x depth 100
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
