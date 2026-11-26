# Threat model — ZK Voting

What this system protects, what it does not, and what it trusts. Written
against the contracts in `src/` as they stand; anything marked as a
limitation is a real gap, not a roadmap promise.

## What is protected

| Property | Mechanism |
| --- | --- |
| One voter, one ballot per election | Per-election nullifier (`keccak256(nullifierSecret, electionId)`), spent in `NullifierRegistry`; a replay reverts. |
| Ballots are unlinkable to voters | The ballot carries only a nullifier, a choice and a proof. The proof shows the voter knows the secrets for *some* commitment in the voter root, without saying which one. |
| The voter set is fixed per election | `voterRoot` is snapshotted at `createElection`; later registrations cannot change it. |
| Results are final once finalized | `finalize` is one-way; tallies are immutable after it. |
| A published result is anchored on-chain | After `finalize`, `attestResults` stores the hash of the finalized result (`keccak256(abi.encode(electionId, mode, voterRoot, tallies, totalVotes, winningChoice, quorum))`); the export carries the mode and the stored hash, and `audit-results` checks the recomputed hash against the anchor. A tampered export fails the check. |
| Cast ballots cannot be silently dropped, reordered or altered | Each election's ballot chain (`keccak256(prevHead, nullifier, voteData)`, stepped on every ballot) commits to the exact ballots cast, in cast order. The export carries the head and `audit-results` recomputes it from the ballot list as its 11th check. A ballot list that drops, reorders or alters a ballot fails the check even when its tallies still add up. The chain only covers ballots the operator publishes: a ballot withheld from the published list is invisible to the audit (its nullifier is unspent on-chain, so compare the ballot count against `totalVotes`). |
| A broken election can be stopped | `cancelElection` (owner-only, pre-finalize) blocks further ballots and finalization. |
| Ballots are counted under the rules the election was created with | Each election pins its voting mode (`Single`, `Approval`, `Ranked` or `Weighted`) at creation; the mode never changes, and `castVote` / `castApprovalVote` / `castRankedVote` / `castWeightedVote` each reject the other modes (`WrongVotingMode`). |

## Trust assumptions (read these first)

1. **The election authority (contract owner) is trusted for setup.**
   It chooses who registers, builds the voter root, creates elections,
   and can cancel them or extend voting windows. A malicious authority
   can register fake voters, exclude real ones, build a root over a
   hand-picked set, or cancel an election it is losing. The contracts
   cannot detect any of that — the root and the registry are just data
   the authority supplies. The mitigation is transparency: the voter
   set and root are public, so anyone can check the root against the
   published commitments (see `tools/voter_tool.py` + `script/ExportRoot.s.sol`).
   The same trust extends to the results attestation: `attestResults`
   is owner-only, so a compromised operator key could anchor a wrong
   result. The anchor only proves *some* authority published *that*
   hash — what catches a wrong one is the audit, which recomputes the
   tally from the ballots and fails the other ten checks first.
2. **The proof verifier is only as good as its key.** `Groth16Verifier`
   checks the real pairing equation, but it is deployed with a
   placeholder trusted-setup key (see `README.md` — the key is
   documented, not hidden). With that key, proofs are not sound: anyone
   can forge a ballot that verifies. The `MockVerifier` used in tests
   accepts everything by design. A production deployment must run a
   real trusted setup and swap the verifier in via `setVerifier`
   (the default for elections created afterwards) or
   `setElectionVerifier` (one election, before its window opens).
   Pinning is per election on purpose: a circuit upgrade must never
   strand ballots already being built, so an election's verifier
   freezes once voting opens.
3. **Keccak, not Poseidon.** Commitments and nullifiers use keccak256,
   which is cheap on-chain but expensive inside a SNARK circuit. The
   scheme's structure is unchanged by swapping the hash, but until a
   Poseidon-based circuit exists, the proof cannot be produced by a
   real prover at all — the on-chain verification path is real, the
   end-to-end proving path is not.
4. **Time is `block.timestamp`.** Voting windows are enforced on
   block timestamps, which validators can skew by seconds. That is
   fine for day-long elections and wrong for second-precision ones.

## What is NOT protected

- **Vote privacy is about *who*, not *how*.** Ballots are public
  on-chain: anyone can see that *some* voter chose option 1. What is
  hidden is *which* registered voter it was. If an election has very
  few voters, the anonymity set is tiny and the hiding is weak.
- **No receipt-freeness — vote buying and coercion are possible.** A
  voter can prove how they voted by revealing their secrets (or by
  voting while the coercer watches). Nothing in the contracts prevents
  this; it is a property of the scheme, not a bug to patch in a later
  PR.
- **The authority can see who registered.** Registration publishes
  commitments, and the authority collects them — it knows the mapping
  from voter to commitment at registration time (it has to, to build
  the root). Unlinkability holds at *ballot* time, not at registration
  time.
- **No protection against a voter losing their secrets.** There is no
  recovery: lose the secret and the nullifier secret, lose the vote.
  The registry has no reset path, by design.
- **Front-running is irrelevant here, griefing is cheap.** Ballots
  carry no funds, so there is nothing to steal by front-running. A
  spammer can submit invalid ballots, but each one pays its own gas
  and reverts — the cost lands on the spammer, not the election.

## Abuse cases the tests pin down

- Double vote in one election → reverts (`NullifierAlreadySpent`);
  the same nullifier value in a *different* election is fine
  (nullifiers are scoped per election).
- Voting before the window, after the window, or in a cancelled
  election → reverts; finalizing before the end → reverts.
- Finalizing below the quorum → reverts (`QuorumNotMet`); the quorum
  itself can only be set before the window opens, and a finalized
  election always met its quorum (`test/ZkVotingInvariants.t.sol`,
  28 invariants, fuzzed).
- Finalizing inside the challenge window → reverts
  (`ChallengeWindowOpen`, with the earliest finalize time); the
  period itself can only be set before the window opens, is capped
  at 365 days (so it can never become a finalization lock-up), and
  a finalized election always waited out its window
  (`test/ZkVotingInvariants.t.sol`, 28 invariants, fuzzed).
- A wrong registered-voter count can only misstate the turnout stat,
  never the tally: the count is the authority's declaration (the
  contract cannot count a Merkle root's leaves), it is frozen once
  voting opens, and an understated count reports turnout over 100%
  rather than being capped — the overrun is visible, not silent.
  The auditor's twelfth check compares the declaration against the
  voter set, and the fuzz pins the on-chain count, turnout and
  leader to the ghost state (`invariant_registeredVoterCountMatchesGhost`,
  `invariant_turnoutMatchesGhost`, `invariant_leaderMatchesGhost`,
  28 invariants, fuzzed).
- Finalized tallies never change; cancelled tallies stay frozen at
  the cancel-time total; voting ends only move forward; each
  election's pinned verifier always matches its ghost pin
  (`test/ZkVotingInvariants.t.sol`, 28 invariants, fuzzed).
- Approval ballots: an empty bitmask or a bit above the choice count
  → reverts (`InvalidApprovals`); `castVote` on an approval election
  and `castApprovalVote` on a single-choice election → revert
  (`WrongVotingMode`); the fuzz pins the mode per election
  (`invariant_votingModeMatchesGhost`, 28 invariants, fuzzed) and
  checks approval tally arithmetic — tallies sum to between
  `totalVotes` and `totalVotes * choices`, no tally above
  `totalVotes`.
- Ranked ballots: a ranking that is short, repeats a choice, or names
  an out-of-range choice → reverts (`InvalidRanking`); `castVote` /
  `castApprovalVote` on a ranked election and `castRankedVote` on a
  single-choice or approval election → revert (`WrongVotingMode`);
  the fuzz pins the mode per election (`invariant_votingModeMatchesGhost`)
  and checks ranked tally arithmetic — tallies are Borda scores that
  sum to `totalVotes * choices * (choices - 1) / 2`, no tally above
  `totalVotes * (choices - 1)`. A ranked ballot's packed ranking is
  only 4 bits per rank position, so the proof's fourth public input
  cannot carry more than the 16-choice cap — the same cap
  `createElection` already enforces. The instant-runoff view reads
  the stored ballots, so a ranked ballot's ranking is on-chain in
  the clear (it was already public in the `BallotCast` event) —
  `irvWinner` adds no new privacy leak, but it is a view over every
  stored ballot, so replaying a very large ranked election
  on-chain would be expensive; call it off-chain. The fuzz pins
  the IRV winner to a real choice on every ranked election with
  ballots (`invariant_irvWinnerIsValidChoice`).
- Weighted ballots: a zero weight → reverts (`ZeroWeight`); a weight
  the voter was not registered with cannot verify in a real circuit,
  because the proof binds (choice, weight) and the root binds
  (commitment, weight) — but the binding is only as strong as the
  circuit, which does not exist yet, so today the MockVerifier
  accepts any weight and the authority's published (commitment,
  weight) set is the only check; `castVote` / `castApprovalVote` /
  `castRankedVote` on a weighted election and `castWeightedVote` on
  any other mode → revert (`WrongVotingMode`); the fuzz pins the
  mode per election (`invariant_votingModeMatchesGhost`) and checks
  weighted tally arithmetic — tallies sum to the total weight cast,
  no tally above it. A heavy voter can win the tally but cannot meet
  a quorum alone: the quorum counts ballots, not weight, by design.
- `setVerifier` to the zero address → reverts; a verifier swap is
  the only way to move from the placeholder key to a real one, and it
  is owner-only, so a compromised owner key can also swap in a
  permissive verifier — owner-key security is out of scope for the
  contracts and must be handled operationally (multisig). Note the
  blast radius is bounded by pinning: swapping the default only
  affects elections created afterwards; changing an existing
  election's pin needs `setElectionVerifier` before its window opens,
  and neither call can touch an election that is already voting.
- `setElectionVoterRoot` can only run before the window opens, so it
  can never strand a cast ballot — no ballot can exist yet at that
  point. But it is also owner-only and the contract cannot tell a
  correct root from a wrong one (only a zero root reverts): a
  malicious or careless authority can swap in a root over a
  hand-picked voter set, exactly as it could by creating the
  election with that root in the first place. The fix adds no new
  trust: it only removes the need to cancel and recreate an
  election when the root was wrong. The mitigation is the same
  transparency as at creation — the voter set and root are public,
  and the fuzz pins the on-chain root to the ghost root
  (`invariant_electionVoterRootMatchesGhost`).
- `pause` / `unpause` are owner-only, so a compromised owner key can
  halt voting — and a pause left in place past the voting windows
  kills the elections it was meant to save (windows keep running
  down in real time). The mitigation is operational: the pause is
  for triage, not for parking — extend the windows before resuming,
  announce the pause and the resume publicly, and keep the owner key
  in a multisig (see the `setVerifier` note above). The pause cannot
  change any cast ballot or tally: it only blocks new ballots, and
  a ballot attempted while paused spends no nullifier. The fuzz
  pins the on-chain flag to the ghost flag
  (`invariant_pausedStateMatchesGhost`, 28 invariants, fuzzed).
- `cloneElection` is owner-only, so a compromised owner key can
  re-run an election under its existing rules — but the clone adds
  no new trust: it can only copy a configuration the owner could
  already create from scratch, and it cannot resurrect ballots,
  change the source's tally, or move a vote between elections
  (nullifiers are per-election, and the clone starts with zero
  tallies and its own chain genesis). The fuzz pins every clone's
  configuration to what its source held at clone time
  (`invariant_cloneMatchesSource`, 28 invariants, fuzzed).
- Vote delegation: a lent-out vote cannot be cast directly
  (`VoteIsDelegated`) and cannot be redeemed twice (each redemption
  spends the delegator's nullifier); a delegation to your own
  nullifier cannot be redeemed (`SelfDelegation`), so one voter
  can never count twice through self-delegation. A delegation
  spends nothing until redemption, so revoking always hands the
  vote back — unless the delegate already redeemed it, in which
  case the vote is cast and the nullifier is spent. The fuzz pins
  every delegation to its ghost record, every redeemed delegation
  to a spent nullifier, and every live delegation to an unspent
  one (`invariant_delegationMatchesGhost`,
  `invariant_redeemedDelegationsAreSpent`,
  `invariant_liveDelegationsAreUnspent`, 28 invariants, fuzzed).
  What delegation does NOT check: the delegate's registration —
  the contract holds no Merkle proof for the delegate, so a
  delegation to an unregistered commitment can never be redeemed
  and must be revoked; the risk is a stranded vote, not a forged
  one, because redemption still requires the delegate's own
  membership proof.

## Out of scope

- The ZK circuit itself (not in this repo), the trusted-setup ceremony,
  and the voter-facing client that builds proofs.
- Sybil resistance at registration: the registry accepts any
  commitment the authority submits; identity verification before
  registration is an off-chain process.
- Liveness of the authority: if the owner key is lost, no new
  elections can be created and no election can be finalized or
  cancelled. There is no backup owner.
