# Gas report — ZK Voting

Measured with Foundry (solc 0.8.39, optimizer on, 200 runs) on
2026-12-01. (First measured with solc 0.8.24 on 2026-11-26;
re-measured after the December maintenance bump to solc 0.8.39.) Sources: `forge snapshot` (`.gas-snapshot`),
`forge build --sizes`, `forge script script/Deploy.s.sol`
(full deployment, no broadcast).

## Contract sizes (EIP-170 limit: 24,576 bytes runtime)

| Contract | Runtime (B) | Initcode (B) | Runtime margin (B) |
| --- | --- | --- | --- |
| ZkVoting | 22,485 | 22,798 | 2,091 |
| Groth16Verifier | 2,794 | 3,799 | 21,782 |
| VoterRegistry | 1,554 | 1,644 | 23,022 |
| MockVerifier | 1,312 | 1,420 | 23,264 |
| NullifierRegistry | 853 | 943 | 23,723 |
| MerkleWrapper (script-only) | 1,225 | 1,253 | 23,351 |
| Identity (library) | 85 | 135 | 24,491 |
| Merkle (library) | 85 | 135 | 24,491 |

Every contract deploys comfortably under the EIP-170 limit — unlike
project #36 (Freelance Reputation Protocol), which exceeded it at
45,222 bytes. No splitting or proxy work is needed here.

## Deployment

`forge script script/Deploy.s.sol` deploys the full system
(VoterRegistry + NullifierRegistry + Groth16Verifier + ZkVoting,
plus the nullifier-ownership transfer to ZkVoting) for
**6,419,282 gas** in one script run. (`ZkVoting` grew by 690 bytes
of runtime with multi-winner top-k (one view plus one error, no new
storage), from the pre-top-k 21,738; deployment is up 145,178 gas
from the pre-top-k 6,274,104 (138,446 of that from top-k, the rest
from the solc 0.8.39 re-measurement). The runtime margin to the EIP-170
limit is now only 2,091 bytes: the next feature must move code out
of `ZkVoting` — the contract is one feature away from the ceiling,
and the view-only top-k was deliberately the last small addition
that fits without a split.)

## Happy-path calls

The `.gas-snapshot` figures are whole-test totals (fixture setup
included), so treat them as upper bounds on the call itself:

| Flow | Snapshot test | Gas (test total) |
| --- | --- | --- |
| Create election | `test_createElectionStoresFields` | 297,447 |
| Cast a ballot (MockVerifier) | `test_castVoteTalliesAndSpendsNullifier` | 513,767 |
| Finalize (3 ballots, winner picked) | `test_finalizePicksWinner` | 645,779 |
| Double-vote rejection | `test_castVoteRejectsDoubleVote` | 535,542 |
| Cancel an election (1 ballot, then blocked vote + finalize) | `test_cancelElectionBlocksVotesAndFinalize` | 549,238 |
| Extend the voting window | `test_extendVotingWindowMovesEndLater` | 521,497 |
| Swap an election's verifier before it opens | `test_setElectionVerifierBeforeOpen` | 729,155 |
| Pin an explicit verifier + ballot | `test_createElectionPinsExplicitVerifier` | 930,435 |
| Set a quorum before the window opens | `test_setQuorumStoresAndEmits` | 296,682 |
| Set a challenge period before the window opens | `test_setChallengePeriodStoresAndEmits` | 306,307 |
| Set a registered-voter count before the window opens | `test_setRegisteredVoterCountStoresAndEmits` | 291,836 |
| Finalize inside the challenge window (reverts, 1 ballot) | `test_finalizeRevertsDuringChallengeWindow` | 544,336 |
| Finalize at the end of the challenge window (1 ballot) | `test_finalizeSucceedsAtChallengeEnd` | 569,536 |
| Clone an election (finalized source, quorum copied) | `test_cloneCopiesConfigAndStartsEmpty` | 848,021 |
| Clone an election (challenge period copied) | `test_cloneCopiesChallengePeriod` | 638,923 |
| Finalize below quorum (reverts, 1 of 2 ballots) | `test_finalizeRejectsBelowQuorum` | 536,635 |
| Read the top-3 (view, 3 approval ballots) | `test_topWinnersReturnsTopChoicesInRankOrder` | 679,056 |
| Create approval election | `test_createApprovalElectionPinsMode` | 588,525 |
| Cast an approval ballot (MockVerifier) | `test_castApprovalVoteTalliesEachApprovedChoice` | 577,582 |
| Finalize approval election (3 ballots) | `test_approvalFinalizeWinnerIsMostApprovals` | 709,717 |
| Create ranked election | `test_createRankedElectionPinsMode` | 588,590 |
| Cast a ranked ballot (MockVerifier) | `test_castRankedVoteScoresBordaPoints` | 623,918 |
| Finalize ranked election (3 ballots) | `test_rankedFinalizeWinnerIsHighestBordaScore` | 805,340 |
| Instant-runoff winner (5 ballots, 2 rounds) | `test_irvCanDisagreeWithBorda` | 921,505 |
| Create weighted election | `test_createWeightedElectionPinsMode` | 588,658 |
| Cast a weighted ballot (MockVerifier) | `test_castWeightedVoteTalliesByWeight` | 670,037 |
| Weighted winner by weight, not ballots | `test_weightedWinnerIsHighestWeightNotMostBallots` | 1,121,797 |
| Quorum counts ballots, not weight | `test_quorumCountsBallotsNotWeight` | 1,097,563 |
| Fix an election's voter root before it opens | `test_fixRootBeforeOpenUpdatesRoot` | 298,371 |
| Attest a finalized result (2 ballots, hash stored) | `test_attestStoresHashOfFinalizedResult` | 666,843 |
| Ballot after a root fix verifies against the new root | `test_ballotAfterFixVerifiesAgainstNewRoot` | 516,964 |
| Ballot chain: two ballots, head recomputed | `test_headAfterTwoBallots` | 589,830 |
| Pause a ballot, then resume and cast it | `test_pauseBlocksBallotAndUnpauseResumes` | 524,223 |
| List elections (5 created, full page + tail page) | `test_fullListInCreationOrder` | 1,327,803 |
| Register a voter | `test_registerMarksVoterRegistered` | 85,071 |
| Spend a nullifier | `test_spendMarksNullifierSpent` | 62,918 |
| Delegate a vote (record + views) | `test_delegateVoteRecordsDelegation` | 464,839 |
| Redeem a delegation (delegate + 2 delegators, 3 ballots) | `test_castDelegatedVoteCountsDelegatePlusDelegators` | 805,110 |
| Revoke a delegation, then vote directly | `test_delegatedVoterCannotVoteDirectlyUntilRevoke` | 559,086 |

## Invariant fuzz cost

`ZkVotingInvariantsTest`: 28 invariants, 256 runs x depth 100
(25,600 handler calls per invariant, 0 reverts). Full suite runs in
~170s locally; the invariant suite dominates that time, as expected
for stateful fuzzing.

## Notes / honest limitations

- The snapshot lists `test_groth16RejectsOffCurveProof` at
  ~1,040,431,333 gas. That is a test-harness measurement artifact of
  the pairing precompile on an off-curve point in a reverting call —
  no real transaction pays it, and the call reverts before any state
  change. It is not a deployment or usage cost.
- Ballot gas above is measured against `MockVerifier` (accepts
  instantly). A ballot against the real `Groth16Verifier` pays the
  `ecPairing` precompile on top — see
  `test_groth16RejectsGarbageProof` (284,898 gas, whole-test total)
  for the order of magnitude of a pairing check.
- `castVote` writes two fresh storage slots on the first ballot of
  an election (tally + nullifier); repeat ballots in the same
  election are cheaper because the tally slot is already warm. The
  ballot-chain head slot is seeded at creation (the genesis hash),
  so each ballot updates it rather than creating it — the chain
  costs one `SSTORE` update per ballot on top of the tally write.
