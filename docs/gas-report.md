# Gas report — ZK Voting

Measured with Foundry (solc 0.8.24, optimizer on, 200 runs) on
2026-11-25. Sources: `forge snapshot` (`.gas-snapshot`),
`forge build --sizes`, `forge script script/Deploy.s.sol`
(full deployment, no broadcast).

## Contract sizes (EIP-170 limit: 24,576 bytes runtime)

| Contract | Runtime (B) | Initcode (B) | Runtime margin (B) |
| --- | --- | --- | --- |
| ZkVoting | 15,770 | 16,098 | 8,806 |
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
**5,076,962 gas** in one script run. (`ZkVoting` grew by 1,074 bytes
of runtime with the clone function, from the pre-clone 14,696;
deployment is up ~215k gas from the pre-clone 4,861,558.)

## Happy-path calls

The `.gas-snapshot` figures are whole-test totals (fixture setup
included), so treat them as upper bounds on the call itself:

| Flow | Snapshot test | Gas (test total) |
| --- | --- | --- |
| Create election | `test_createElectionStoresFields` | 297,401 |
| Cast a ballot (MockVerifier) | `test_castVoteTalliesAndSpendsNullifier` | 510,493 |
| Finalize (3 ballots, winner picked) | `test_finalizePicksWinner` | 635,642 |
| Double-vote rejection | `test_castVoteRejectsDoubleVote` | 532,221 |
| Cancel an election (1 ballot, then blocked vote + finalize) | `test_cancelElectionBlocksVotesAndFinalize` | 546,866 |
| Extend the voting window | `test_extendVotingWindowMovesEndLater` | 518,934 |
| Swap an election's verifier before it opens | `test_setElectionVerifierBeforeOpen` | 725,589 |
| Pin an explicit verifier + ballot | `test_createElectionPinsExplicitVerifier` | 924,626 |
| Set a quorum before the window opens | `test_setQuorumStoresAndEmits` | 295,646 |
| Clone an election (finalized source, quorum copied) | `test_cloneCopiesConfigAndStartsEmpty` | 843,068 |
| Finalize below quorum (reverts, 1 of 2 ballots) | `test_finalizeRejectsBelowQuorum` | 531,274 |
| Create approval election | `test_createApprovalElectionPinsMode` | 585,840 |
| Cast an approval ballot (MockVerifier) | `test_castApprovalVoteTalliesEachApprovedChoice` | 576,315 |
| Finalize approval election (3 ballots) | `test_approvalFinalizeWinnerIsMostApprovals` | 706,019 |
| Create ranked election | `test_createRankedElectionPinsMode` | 585,884 |
| Cast a ranked ballot (MockVerifier) | `test_castRankedVoteScoresBordaPoints` | 622,656 |
| Finalize ranked election (3 ballots) | `test_rankedFinalizeWinnerIsHighestBordaScore` | 801,699 |
| Instant-runoff winner (5 ballots, 2 rounds) | `test_irvCanDisagreeWithBorda` | 920,198 |
| Create weighted election | `test_createWeightedElectionPinsMode` | 585,863 |
| Cast a weighted ballot (MockVerifier) | `test_castWeightedVoteTalliesByWeight` | 668,860 |
| Weighted winner by weight, not ballots | `test_weightedWinnerIsHighestWeightNotMostBallots` | 1,119,360 |
| Quorum counts ballots, not weight | `test_quorumCountsBallotsNotWeight` | 1,090,600 |
| Fix an election's voter root before it opens | `test_fixRootBeforeOpenUpdatesRoot` | 297,902 |
| Attest a finalized result (2 ballots, hash stored) | `test_attestStoresHashOfFinalizedResult` | 659,247 |
| Ballot after a root fix verifies against the new root | `test_ballotAfterFixVerifiesAgainstNewRoot` | 513,686 |
| Ballot chain: two ballots, head recomputed | `test_headAfterTwoBallots` | 584,453 |
| Pause a ballot, then resume and cast it | `test_pauseBlocksBallotAndUnpauseResumes` | 521,048 |
| Register a voter | `test_registerMarksVoterRegistered` | 85,074 |
| Spend a nullifier | `test_spendMarksNullifierSpent` | 62,891 |

## Invariant fuzz cost

`ZkVotingInvariantsTest`: 19 invariants, 256 runs x depth 100
(25,600 handler calls per invariant, 0 reverts). Full suite runs in
~100s locally; the invariant suite dominates that time, as expected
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
  election are cheaper because the tally slot is already warm. The
  ballot-chain head slot is seeded at creation (the genesis hash),
  so each ballot updates it rather than creating it — the chain
  costs one `SSTORE` update per ballot on top of the tally write.
