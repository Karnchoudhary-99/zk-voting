# Gas report — ZK Voting

Measured with Foundry (solc 0.8.24, optimizer on, 200 runs) on
2026-11-26. Sources: `forge snapshot` (`.gas-snapshot`),
`forge build --sizes`, `forge script script/Deploy.s.sol`
(full deployment, no broadcast).

## Contract sizes (EIP-170 limit: 24,576 bytes runtime)

| Contract | Runtime (B) | Initcode (B) | Runtime margin (B) |
| --- | --- | --- | --- |
| ZkVoting | 21,738 | 22,066 | 2,838 |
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
**6,274,104 gas** in one script run. (`ZkVoting` grew by 3,922 bytes
of runtime with vote delegation (delegate/revoke/redeem, views,
events, errors), from the pre-delegation 17,816; deployment is up
786,731 gas from the pre-delegation 5,487,373. The runtime margin
to the EIP-170 limit is now only 2,838 bytes: the next large feature
must either stay small or move code out of `ZkVoting` — the contract
is one feature away from the ceiling.)

## Happy-path calls

The `.gas-snapshot` figures are whole-test totals (fixture setup
included), so treat them as upper bounds on the call itself:

| Flow | Snapshot test | Gas (test total) |
| --- | --- | --- |
| Create election | `test_createElectionStoresFields` | 298,740 |
| Cast a ballot (MockVerifier) | `test_castVoteTalliesAndSpendsNullifier` | 511,832 |
| Finalize (3 ballots, winner picked) | `test_finalizePicksWinner` | 639,329 |
| Double-vote rejection | `test_castVoteRejectsDoubleVote` | 533,560 |
| Cancel an election (1 ballot, then blocked vote + finalize) | `test_cancelElectionBlocksVotesAndFinalize` | 548,205 |
| Extend the voting window | `test_extendVotingWindowMovesEndLater` | 520,273 |
| Swap an election's verifier before it opens | `test_setElectionVerifierBeforeOpen` | 726,928 |
| Pin an explicit verifier + ballot | `test_createElectionPinsExplicitVerifier` | 925,965 |
| Set a quorum before the window opens | `test_setQuorumStoresAndEmits` | 297,029 |
| Set a challenge period before the window opens | `test_setChallengePeriodStoresAndEmits` | 306,864 |
| Set a registered-voter count before the window opens | `test_setRegisteredVoterCountStoresAndEmits` | 292,247 |
| Finalize inside the challenge window (reverts, 1 ballot) | `test_finalizeRevertsDuringChallengeWindow` | 543,071 |
| Finalize at the end of the challenge window (1 ballot) | `test_finalizeSucceedsAtChallengeEnd` | 568,038 |
| Clone an election (finalized source, quorum copied) | `test_cloneCopiesConfigAndStartsEmpty` | 845,281 |
| Clone an election (challenge period copied) | `test_cloneCopiesChallengePeriod` | 637,489 |
| Finalize below quorum (reverts, 1 of 2 ballots) | `test_finalizeRejectsBelowQuorum` | 534,982 |
| Create approval election | `test_createApprovalElectionPinsMode` | 589,078 |
| Cast an approval ballot (MockVerifier) | `test_castApprovalVoteTalliesEachApprovedChoice` | 577,945 |
| Finalize approval election (3 ballots) | `test_approvalFinalizeWinnerIsMostApprovals` | 707,693 |
| Create ranked election | `test_createRankedElectionPinsMode` | 589,144 |
| Cast a ranked ballot (MockVerifier) | `test_castRankedVoteScoresBordaPoints` | 624,310 |
| Finalize ranked election (3 ballots) | `test_rankedFinalizeWinnerIsHighestBordaScore` | 803,401 |
| Instant-runoff winner (5 ballots, 2 rounds) | `test_irvCanDisagreeWithBorda` | 921,972 |
| Create weighted election | `test_createWeightedElectionPinsMode` | 589,123 |
| Cast a weighted ballot (MockVerifier) | `test_castWeightedVoteTalliesByWeight` | 670,556 |
| Weighted winner by weight, not ballots | `test_weightedWinnerIsHighestWeightNotMostBallots` | 1,122,730 |
| Quorum counts ballots, not weight | `test_quorumCountsBallotsNotWeight` | 1,093,970 |
| Fix an election's voter root before it opens | `test_fixRootBeforeOpenUpdatesRoot` | 299,241 |
| Attest a finalized result (2 ballots, hash stored) | `test_attestStoresHashOfFinalizedResult` | 660,688 |
| Ballot after a root fix verifies against the new root | `test_ballotAfterFixVerifiesAgainstNewRoot` | 515,025 |
| Ballot chain: two ballots, head recomputed | `test_headAfterTwoBallots` | 585,703 |
| Pause a ballot, then resume and cast it | `test_pauseBlocksBallotAndUnpauseResumes` | 522,409 |
| List elections (5 created, full page + tail page) | `test_fullListInCreationOrder` | 1,325,243 |
| Register a voter | `test_registerMarksVoterRegistered` | 85,074 |
| Spend a nullifier | `test_spendMarksNullifierSpent` | 62,891 |
| Delegate a vote (record + views) | `test_delegateVoteRecordsDelegation` | 465,233 |
| Redeem a delegation (delegate + 2 delegators, 3 ballots) | `test_castDelegatedVoteCountsDelegatePlusDelegators` | 806,141 |
| Revoke a delegation, then vote directly | `test_delegatedVoterCannotVoteDirectlyUntilRevoke` | 560,255 |

## Invariant fuzz cost

`ZkVotingInvariantsTest`: 28 invariants, 256 runs x depth 100
(25,600 handler calls per invariant, 0 reverts). Full suite runs in
~170s locally; the invariant suite dominates that time, as expected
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
