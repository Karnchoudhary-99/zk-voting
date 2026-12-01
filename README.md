# ZK Voting

Private on-chain voting with zero-knowledge proofs — cast a ballot
without revealing who you are, and prove the tally without trusting
a counter.

> **Status:** complete — public since 2026-11-28 (project #40 of the portfolio program).

## Roadmap

- [x] Project scaffold (README roadmap, license, gitignore, CI)
- [x] Ballot commitments (voter registration, commitment scheme, nullifiers)
- [x] ZK proof verification (Groth16-style verifier interface, proof checks)
- [x] Election lifecycle (create, open, close, tally)
- [x] Double-vote protection (nullifier registry, replay rejection)
- [x] Tally + results (verifiable counts, public results)
- [x] Invariant fuzz tests + gas report
- [x] Off-chain voter tooling (Python: commitments, roots, proofs, tally audit)
- [x] Election administration (cancel, extend window, threat model, runbook)
- [x] Independent results audit (export script + 12-check audit vs ballots and voter set)
- [x] Results attestation (on-chain anchor of the finalized result hash; tooling mirror + audit check)
- [x] Ballot chain (tamper-evident hash chain over cast ballots; tooling mirror + audit check)
- [x] Per-election verifier pinning (each election pins its verifier at creation; pre-open swap, frozen once voting opens)
- [x] Quorum / minimum turnout (setQuorum, finalize gate, simulate --quorum)
- [x] Approval voting (bitmask ballots, per-election mode, fuzz + tooling)
- [x] Ranked-choice voting (Borda count, per-election mode, fuzz + tooling)
- [x] Instant-runoff tally (stored ranked ballots, `irvWinner` view, fuzz + tooling)
- [x] Weighted voting (weight per voter, weighted tallies, fuzz + tooling)
- [x] Pre-open voter-root fix (setElectionVoterRoot, operator script, fuzz + demo)
- [x] Emergency pause (pause/unpause halts ballot casting contract-wide; lifecycle ops keep working; fuzz + demo)
- [x] Election cloning (cloneElection copies config into a fresh election with a new window; fuzz + demo step 15 + operator script)
- [x] Election discovery (paginated `getElectionIds` + `ListElections` operator script + demo step 16)
- [x] Finalize challenge window (setChallengePeriod, finalize gate, clone copy, fuzz + demo step 17 + operator script)
- [x] Turnout stats (registered-voter count, turnoutOf, leaderOf, fuzz + demo step 18 + operator script + stats CLI + audit check 12)
- [x] Vote delegation (delegateVote, revokeDelegation, castDelegatedVote, fuzz + demo step 19 + tooling mirror)
- [x] Multi-winner top-k (`topWinners` ranks the top k choices by tally in any mode, fuzz + tooling mirror + demo step 20)
- [x] Election archive (one self-contained JSON file per election — export + ballots + voter commitments, manifest-sealed, verifiable offline from public data)
- [x] Election report (publishable Markdown report — recomputed result table, winner/top-k, turnout, quorum, verification verdict; full-triple and archive inputs)
- [x] Election comparison (side-by-side Markdown comparison of two elections — headline table, per-choice tallies with deltas, MATCH/DIFFER/FAIL verdict; export-triple and archive inputs per side)
- [x] Election timeline (Markdown timeline of one election — created event, every ballot in chain order with running tallies and the leader after it, quorum/leader-change milestones, verification verdict; invalid ballots listed but never counted; export-triple and archive inputs)
- [x] Election digest (Markdown digest over several elections — one row per election with winner and verification, totals by status, ALL VERIFIED / SOME FAILED verdict; repeatable --archive or a --dir of archives; duplicate election ids rejected)
- [x] Ballot receipt verification (Markdown verification of one ballot receipt — found in the published list, actually counted, election finalized, nullifier from a registered voter; COUNTED / FOUND BUT NOT COUNTED / NOT FOUND verdict; export-triple and archive inputs, --receipt or --receipt-file)
- [x] CSV export for auditors (ballots.csv with one row per ballot incl. receipts + results.csv with recomputed tallies and shares + summary.json with the verification verdict; export-triple and archive inputs; files written even when verification fails, exit 1)
- [x] Batch receipt verification (Markdown verification of a whole batch of ballot receipts at once — one row per receipt with its verdict, ballot position and choice, per-verdict counts, duplicate submissions flagged; ALL COUNTED / SOME FAILED verdict; export-triple and archive inputs, repeatable --receipt or --receipts file)
- [x] Self-review checklist passed 2026-11-24 (fresh-clone verification: 164 Foundry + 56 pytest green, demo + audit verified, docs/self-review.md), re-run 2026-11-25 (218 Foundry + 79 pytest green, 18 invariants, demo + audit verified), re-run 2026-11-26 (308 Foundry + 111 pytest green, 29 invariants, demo + audit + archive verified, docs/self-review.md), re-run 2026-11-27 (308 Foundry + 123 pytest green, 29 invariants, demo + audit + archive + report verified, docs/self-review.md) and re-run 2026-11-27 (308 Foundry + 154 pytest green, 29 invariants, demo + audit + archive + report + compare + timeline verified, docs/self-review.md; fresh-clone step blocked by an execution-risk check — verified on the main work tree at the same commit instead, retry the clone step later) and re-run 2026-11-27 (308 Foundry + 166 pytest green, 29 invariants, demo + audit + archive + report + compare + timeline + digest verified, docs/self-review.md; fresh-clone step retried and resolved — verified on a genuine fresh clone at PR #51) and re-run 2026-11-27 (308 Foundry + 229 pytest green, 29 invariants, demo + audit + archive + report + compare + timeline + digest + receipt + batch receipts + CSV verified, docs/self-review.md) and final re-run 2026-11-28 (308 Foundry + 229 pytest green, 29 invariants, demo + audit + archive + report + compare + timeline + digest + receipt + batch receipts + CSV verified on a genuine fresh clone at the flip commit, docs/self-review.md) — flipped public 2026-11-28

## Design

- Voters register once and receive a secret identity commitment.
- A ballot is a commitment plus a zero-knowledge proof that the voter
  is registered and has not voted before — the proof reveals nothing
  about which voter cast it.
- Each ballot carries a nullifier: voting twice with the same identity
  reuses the nullifier and is rejected on-chain.
- The tally is computed from the ballots alone, so anyone can verify
  the result without trusting the election operator.

## Ballot commitments (done)

Identity scheme — `src/Identity.sol` (Semaphore-style, simplified):

```
commitment = keccak256(secret, nullifierSecret)        // registered on-chain
nullifier  = keccak256(nullifierSecret, electionId)    // published with ballot
```

- `VoterRegistry` — the election authority registers identity
  commitments (`register` / `registerBatch`, all-or-nothing batches),
  can revoke pre-election corrections (`revoke`), and enumerates the set
  (`registeredCount`, `commitmentAt`).
- `NullifierRegistry` — per-election spent-nullifier tracking. Only the
  voting contract (owner) may `spendNullifier`; a second spend of the
  same nullifier in the same election reverts, which is the double-vote
  rejection. Nullifiers are scoped per election, so votes across
  elections stay unlinkable.

Honest limitation: the scheme uses keccak256, which is cheap on-chain
but expensive inside a SNARK circuit. A production deployment would swap
in a SNARK-friendly hash (Poseidon / MiMC) so the same computation runs
inside the zero-knowledge circuit — the scheme's structure is unchanged,
only the hash function changes.

## Proof verification (done)

- `IVerifier` — the proof interface. A ballot's proof is verified
  against the public inputs `[voterRoot, nullifier, electionId, payload]`,
  where the payload is the statement being proved: the choice for a
  single ballot, the approval bitmask, the packed ranking, the bound
  (choice, weight) value, the delegate's commitment for a delegation,
  the bound (choice, delegate) value for a delegated ballot, or zero
  for a revocation. The circuit proves membership in the voter root,
  correct nullifier derivation, and the stated payload — without
  revealing the voter.
- `Groth16Verifier` — the real Groth16 verification equation
  (`e(-A,B) · e(α,β) · e(vk_x,γ) · e(C,δ) == 1`) over alt_bn128, using
  the pairing precompile. The verifying key is fixed at deployment.
- `MockVerifier` — a test double with an owner-set accept/reject switch
  that records the public inputs it received. Tests and the demo use it
  because there is no real circuit yet.

Honest limitation: there is no circuit and no trusted setup yet, so the
deployed verifier key is a *placeholder* built from the curve
generators — no valid proof exists for it, and it rejects every proof.
`ZkVoting.setVerifier` swaps in the real key once the setup exists.
The G2 generator coordinates were verified against py_ecc and the
pairing precompile (the precompile takes G2 as
imaginary-first, real-second).

Per-election pinning: each election pins its own verifier at creation
(`createElection(..., verifier_)` — pass `address(0)` to pin the
current default). Circuits get upgraded, and voters build proofs
against one circuit version, so a mid-election verifier swap would
strand their proofs: the pin is frozen once the voting window opens.
The owner may still fix a misconfigured pin with
`setElectionVerifier`, but only before voting starts, and
`setVerifier` (which changes the default for future elections only)
never touches elections already created. Read an election's pin with
`electionVerifier`. The fuzz suite pins a second mock verifier on
half its elections and asserts the on-chain pin always matches the
ghost pin.

## Election lifecycle (done)

- `ZkVoting` — the authority creates elections with a snapshotted voter
  root (`createElection`, 2–16 choices, registration/voting windows);
  anyone casts a ballot during the window (`castVote`: proof check,
  then nullifier spend — a double vote reverts); the authority
  finalizes after the window (`finalize`, one-way), and anyone reads
  the tally (`results`, `getElection`). Ties go to the earliest-listed
  choice. `setVerifier` swaps the proof verifier (the default for
  elections created afterwards — existing elections keep the verifier
  they pinned at creation; see the proof-verification section).
  A misconfigured pin can be fixed before voting opens with
  `setElectionVerifier`. A voter root built from a stale voter set
  can be fixed the same way — `setElectionVoterRoot`, also only
  before voting opens, so no ballot is ever stranded by the change.
  The authority can
  also stop a broken election (`cancelElection`: one-way, blocks
  further ballots and finalization) or give voters more time
  (`extendVotingWindow`: forward-only, while voting is still open).
  An election may also carry a minimum-turnout quorum (`setQuorum`,
  owner-only, before voting opens, 0 = none): `finalize` reverts
  while turnout is short, so the authority extends the window to
  collect more ballots — or cancels. The quorum is frozen once
  voting opens, like the pinned verifier; read it with `quorumOf`
  and `quorumMet`. An election may also carry a challenge period
  (`setChallengePeriod`, owner-only, before voting opens, 0 = no
  delay): `finalize` reverts while the cooling-off window is open
  (`ChallengeWindowOpen`, with the earliest finalize time), so
  auditors get time to check the ballots and the tally against the
  chain — and the authority can cancel a compromised election before
  its result becomes immutable. The period is frozen once voting
  opens, capped at 365 days, and read with `challengePeriodOf` and
  `finalizeAt`. The authority can also halt ballot casting
  across every election at once (`pause`, owner-only): all five cast
  functions revert (`VotingIsPaused`) while paused, and no ballot is
  accepted anywhere — the emergency brake for a verifier bug, a bad
  circuit deployment, or a compromised operator key discovered
  mid-election. Nothing already cast is touched, and finalize,
  cancel, extend and attest keep working while paused; `unpause`
  resumes voting where it left off (windows keep running down in
  real time, so extend any window the pause cut short). Read the
  flag with `paused`. A finished (or cancelled) election can be
  re-run with `cloneElection` (owner-only): it copies the source's
  choices, voter root, pinned verifier, mode, quorum and challenge
  period into a fresh
  election with a new title and window — the clone starts empty, so
  the re-run never inherits the source's votes, and voters who voted
  in the source can vote again (nullifiers are per-election). See
  `script/CloneElection.s.sol` for the operator script. Elections
  are listed with `getElectionIds(offset, limit)` — ids are dense
  from 1, so `getElectionIds(0, electionCount())` lists them all;
  pages clamp at the end and an offset past the end returns an
  empty array. `script/ListElections.s.sol` prints the same listing
  (one row per election: title, mode, state, tallies, total votes,
  current winner) against a deployed contract, or against two fresh
  elections as a dry run. An election may also be an approval election
  (see below): each ballot approves a subset of the choices, and the
  winner is the choice with the most approvals. See `docs/operator-runbook.md` for the end-to-end authority flow
  and `docs/threat-model.md` for what the system does and does not
  protect.
- `Merkle` — root computation and membership proofs over the registered
  commitments (sorted-pair hashing, so proofs never state left/right).
  The root is built from commitments in registration order; the
  authority computes it off-chain and passes it to `createElection`.

## Approval voting (done)

Most elections are single-choice: one ballot votes for exactly one
choice. An approval election (`createApprovalElection`, same
arguments as `createElection`) lets each voter approve any subset of
the choices: the ballot carries a bitmask (`approvals`, bit `i` set
= choice `i` approved, at least one bit set, no bits above the
choice count) via `castApprovalVote`, and the tally counts one
approval per set bit — so `totalVotes` still counts ballots while
the tallies can sum to more than `totalVotes`. The winner is the
choice with the most approvals (ties go to the earliest-listed
choice), and the quorum counts ballots, not approvals. The bitmask
is the fourth public input of the proof, exactly where a single
choice would be, so the proof binds the ballot to the approved set.

The mode is fixed at creation and never changes: `castVote` only
works on single-choice elections and `castApprovalVote` only on
approval ones (`WrongVotingMode` otherwise), and an empty bitmask or
a bit above the choice count reverts (`InvalidApprovals`). Read an
election's mode with `electionMode` (it is not part of
`getElection`'s tuple — the same 10-return stack limit as the
verifier and the quorum). The fuzz suite creates approval elections
for a third of its seeds and pins the mode with
`invariant_votingModeMatchesGhost`. The voter tool dry-runs
approval elections too: `simulate-election --mode approval` draws
random non-empty bitmasks, and `audit` / `audit-results --mode
approval` recompute the tallies from the set bits. The demo
(`script/Demo.s.sol`) runs an approval election after the
single-choice one: Green wins with 2 approvals from 2 ballots.

## Ranked voting (Borda count)

A ranked election (`createRankedElection`, same arguments as
`createElection`) lets each voter rank every choice from most to
least preferred, and counts Borda points: the top-ranked choice
gets `n - 1` points, the next `n - 2`, down to 0 for the last, so a
choice nobody loves but everybody tolerates can still win — the
winner is the highest total score (ties go to the earliest-listed
choice). The tally for a choice is its Borda score, so the tallies
sum to `totalVotes * n * (n - 1) / 2` while `totalVotes` still counts
ballots and the quorum still counts ballots. The ballot is cast with
`castRankedVote` and must rank every choice exactly once: a short
ranking, a duplicate, or an out-of-range index reverts
(`InvalidRanking`). The ranking packs into the proof's fourth public
input — 4 bits per rank position, top rank in the lowest nibble, so
up to 16 choices fit in 64 bits — which binds the ballot to the
exact ranking; `BallotCast` carries the packed value, and the voter
tool's `pack-ranking` command computes it (`pack-ranking --ranking
2,0,1` prints `258`). `castVote` and `castApprovalVote` both reject
ranked elections (`WrongVotingMode`), and `castRankedVote` rejects
the other two modes, so a ballot can never be counted under the
wrong rules. The fuzz suite creates ranked elections for a third of
its seeds, shuffles the rankings, and pins the Borda arithmetic
(tallies sum to the Borda total, no tally above
`totalVotes * (n - 1)`) plus the mode. The voter tool dry-runs
ranked elections too: `simulate-election --mode ranked` draws random
full rankings, and `audit` / `audit-results --mode ranked` recompute
the Borda tallies from the ranking lists (a receipt for a ranked
ballot is computed from the packed ranking — `check-receipt` takes
`--mode ranked` for that). The demo runs a ranked election after
the approval one: Blue wins with 4 Borda points from 3 ballots.

## Instant runoff (ranked elections)

Borda rewards broad second-preference support; instant runoff
rewards first-preference majorities — and the two can disagree on
the same ballots. Every ranked ballot's packed ranking is stored
on-chain (`rankedBallotAt`, `rankedBallotCount` — the count always
equals `totalVotes`, so an auditor can check nothing was dropped),
and `irvWinner` recomputes the runoff from those ballots: each
round counts every ballot's top surviving choice, a choice with
more than half the ballots wins, otherwise the lowest-tally choice
is eliminated and its ballots flow to their next surviving
preference. Ties for lowest are broken by eliminating the
highest-index choice among the tied lowest, so the result is
deterministic. It returns the winner and the number of counting
rounds run, and reverts on an election with no ballots yet
(`NoBallots`) or a non-ranked election (`WrongVotingMode`).

The finalized winner (`results`, and the one `finalize` emits)
stays the Borda winner — IRV is a read-only second opinion, not a
second finalization path, so it can never split an election into
two winners. The demo shows the disagreement plainly: five ballots
(Red > Blue > Green ×2, Blue > Green > Red ×2, Green > Red > Blue
×1) give Borda to Blue with 6 points, while IRV eliminates Green
in round 1 and Red wins 3–2 in round 2. The voter tool mirrors the
count (`irv` command over a ballots file, and `simulate-election
--mode ranked` prints the IRV winner next to the Borda one), and
the fuzz suite's 15th invariant pins the IRV winner to a real
choice on every ranked election with ballots. Gas note: `irvWinner`
is a view over every stored ballot, so it is for operators and
auditors calling off-chain — replaying a very large ranked
election inside a transaction would be expensive.

## Weighted voting

A weighted election (`createWeightedElection`, same arguments as
`createElection`) gives each voter a weight — a token balance, a
stake, a share count — and counts each ballot at its weight: the
tally for a choice is the sum of the weights of the ballots cast
for it, so a single heavy voter can outvote several light ones, and
the winner is the highest weighted tally (ties go to the
earliest-listed choice). `totalVotes` still counts ballots, not
weight, and the quorum still counts ballots — a heavy voter can win
the tally but cannot meet a quorum alone. The voter root is over
weighted leaves (`Identity.computeWeightedLeaf`: keccak256 of
commitment and weight), so the weight is bound into the root
itself: a voter can never claim more weight than the authority
registered for them. The ballot is cast with `castWeightedVote`
and carries its weight; a zero weight reverts (`ZeroWeight`) — it
would spend a nullifier while counting for nothing. The choice and
weight are bound together in the proof's fourth public input as
keccak256(choice, weight) reduced modulo the alt_bn128 scalar
field, which keeps the input a valid field element for the real
Groth16 verifier while binding the proof to exactly one
(choice, weight) pair; `castVote`, `castApprovalVote` and
`castRankedVote` all reject weighted elections
(`WrongVotingMode`), so a ballot can never be counted under the
wrong rules. Both events fire for a weighted ballot: `BallotCast`
(the choice, for uniform indexing) and `WeightedBallotCast`
(choice + weight, the record an auditor recomputes the weighted
tally from). One honest limit: weights are assigned by the
authority at registration, so they are only as trustworthy as the
published (commitment, weight) set — the authority must publish
it, or nobody can audit the weights. The fuzz suite creates
weighted elections for a quarter of its seeds and pins the
weighted arithmetic (tallies sum to the weights cast, no tally
above the total weight) plus the mode. The voter tool dry-runs
weighted elections too: `simulate-election --mode weighted` draws
seeded weights 1–5 per voter, and `audit` / `audit-results --mode
weighted` recompute the weighted tallies from the ballots' weights
(a receipt for a weighted ballot is computed from the bound
(choice, weight) value — `check-receipt` takes `--mode weighted`
for that). The demo runs a weighted election after the ranked one:
Red wins with 4 weighted votes from 3 ballots.

## Off-chain voter tooling (done)

- `tools/voter_tool.py` — dependency-free Python companion to the
  contracts: identity commitments and nullifiers (`Identity.sol`),
  Merkle roots and proofs (`Merkle.sol`), seeded voter-set generation,
  a CLI (`gen-identities`, `commitment`, `nullifier`, `root`, `proof`,
  `verify`), and an offline tally audit from ballot lists (flags
  duplicate nullifiers and out-of-range choices), plus
  `audit-results`, which checks an exported election against its
  ballots and voter set (see below), and `simulate-election`, which
  runs a whole election off-chain — voter set, root, shuffled ballots
  at a chosen turnout, recomputed tally, ballot receipts, and the
  full audit (10 checks: the 8 base checks plus the quorum and
  ballot-chain checks the simulation carries) — so the authority can dry-run an election and
  demos can run one without touching a chain. `simulate-election
  --quorum N` reports whether the simulated turnout clears the bar,
  and exits non-zero when it does not — the same verdict `finalize`
  gives on-chain. `simulate-election --mode approval` dry-runs an
  approval election instead (random non-empty bitmask ballots), and
  `audit` / `audit-results --mode approval` audit one — the ballot
  `choice` values are bitmasks there, and the tallies recompute from
  the set bits. See `tools/README.md`
  for the worked end-to-end example.
- `script/ExportRoot.s.sol` — recompute any voter set's root with the
  on-chain Merkle library before creating the election, so a
  tool/contract mismatch is caught early.
- `test/OffchainTooling.t.sol` — the tool-generated fixtures are
  verified on-chain (commitments match secrets, root matches the
  library, proofs verify). `tools/test_voter_tool.py` pins the Python
  code to on-chain known-answer vectors; CI runs both suites.

## Independent results audit (done)

Anyone can check a published result without trusting the authority:

1. Export the on-chain result: `ZK_VOTING=0x... ELECTION_ID=1 forge
   script script/ExportResults.s.sol --rpc-url <url>` writes
   `exports/election-1-results.json` (built by
   `script/ResultsJson.sol` from live `getElection`/`results` reads).
2. Collect the ballots from the `BallotCast` event log into
   `exports/election-1-ballots.json`
   (`{"ballots": [{"nullifier": "0x...", "choice": 0}]}`).
3. Run the audit:

```bash
python3 tools/voter_tool.py audit-results \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json \
  --voters tools/fixtures/voter-set.json --election-id 1
```

It checks 12 things and exits non-zero if any fails: the exported
tallies/total/winner recompute from the ballots, the election is
finalized and not cancelled, no duplicate nullifiers, no out-of-range
choices, the exported voter root is the Merkle root of the voter set,
every ballot's nullifier derives from a registered voter's
nullifier secret for this election — so a phantom ballot from outside
the voter set fails the audit even when its tally adds up — the
recomputed total meets the exported quorum (the export always carries
one now; exports written before quorums existed skip that check),
and — when the election was attested — the attestation hash recomputed
from the exported fields matches the on-chain anchor (exports from
unattested elections skip that check), the ballot-chain head
recomputed from the ballot list matches the exported head (exports
without one skip that check), and the exported registered-voter
count matches the voter set (exports without one skip that check).
`test/ExportResults.t.sol` runs a real election and writes both export
files, and CI audits them with the same command above.

Each voter can also check their own ballot was counted: `receipt
--nullifier-secret <yours> --election-id 1 --choice 0` prints the
ballot receipt (`keccak256(abi.encode(nullifier, choice,
electionId))`), and `check-receipt --receipt <it> --ballots
<ballots.json> --election-id 1` reports `counted` or `NOT FOUND`
against the published ballot list — without revealing which
commitment voted.

## Results attestation (done)

After `finalize`, the authority can anchor the result on-chain with
`attestResults(electionId)` (owner-only, once): it stores
`keccak256(abi.encode(electionId, mode, voterRoot, tallies,
totalVotes, winningChoice, quorum))` — the hash `ZkVoting`
exposes as the public pure `computeAttestationHash` — and emits it
as `ResultsAttested`. The hash binds the result to the exact rules
it was counted under (the mode byte) and the voter set it was
counted from (the root), so a tampered export hashes differently.
`script/AttestResults.s.sol` is the operator-side script
(`ZKVOTING=0x... ELECTION_ID=1 forge script
script/AttestResults.s.sol --broadcast`), and the export carries
the mode and the stored hash, so the auditor needs no second read:
`attestation-hash --results exports/election-1-results.json`
prints the hash the tool computes from the export, and
`audit-results` checks it against the anchor as its 10th check.
One-shot by design — the finalized state the hash covers is
immutable, so there is nothing legitimate to re-attest — and
attesting before finalization reverts (`NotFinalized`).

Honest limitation: the attestation is evidence, not proof. A
compromised operator key could attest a wrong result — the anchor
only proves *some* authority published *that* hash. What catches
a wrong attestation is the audit itself: it recomputes the tally
from the ballots, so an attested result whose tallies do not add
up fails the other ten checks first.

## Ballot chain (done)

Every election also holds a tamper-evident ballot chain: a running
hash head, seeded at creation from the election id alone
(`computeBallotChainGenesis`) and stepped on every cast ballot
with `keccak256(prevHead, nullifier, voteData)`, where `voteData`
is the ballot's fourth public input — the choice, the approval
bitmask, the packed ranking, or the bound choice-weight value.
The head therefore commits to the exact ballots cast, in the exact
order they were cast: a dropped, inserted, reordered or altered
ballot recomputes to a different head. Each step emits
`BallotChained(electionId, ballotIndex, newHead)`, so an auditor
can replay the chain from events alone, and `ballotChainHeadOf`
reads the current head (it is the genesis hash before any ballot
is cast). The chain is independent of the voter root on purpose —
a pre-open root fix changes no ballot and leaves the chain intact.

The off-chain tool mirrors the chain exactly
(`compute_ballot_chain`, `ballot-chain --ballots ballots.json
--election-id N`), the export carries the head
(`ballot_chain_head`), and `audit-results` checks it as its 11th
check: the head recomputed from the ballot list must equal the
exported head. A ballot list that drops, reorders or alters a
ballot fails that check even when its tallies still add up.

Honest limitation: the chain adds tamper evidence, not privacy —
nullifiers and vote contents are already public in the ballot
events. And the chain only covers ballots the operator publishes:
a ballot withheld from the published list is invisible to the
audit (its nullifier is unspent on-chain, so a careful auditor
compares the ballot count against `totalVotes` too — the audit
already does, via `total_matches`).

## Turnout stats (done)

Turnout is a headline stat, not a gate. The authority declares how
many voters an election's root covers with `setRegisteredVoterCount`
before the window opens (0 = undeclared, the default) — frozen once
voting opens, like the quorum, so the denominator cannot move after
ballots are cast — and `turnoutOf` reports `(totalVotes,
registeredVoterCount, turnoutBps)`. The basis points round down (2 of
3 is 6666), report 0 when no count was declared, and report over
10000 honestly when the declared count understates the ballots cast:
the overrun is the signal the declaration disagrees with the ballots,
not a value to cap away. The count never gates voting or finalization
— the voter root is the only admission check — so a wrong count can
only misstate the stat, never strand a ballot.

`leaderOf` reports the live leader with its margin over the runner-up
(first-max leader, ties to the earliest choice, margin 0 on a tie), so
a dashboard can show the race before finalization. `cloneElection`
copies the count with the rest of the config.

Off-chain, `tools/voter_tool.py stats` prints the same numbers from
the export (turnout, per-choice shares of the tally total, leader and
margin, quorum status) — recomputed from the ballots, never trusting
the export's tallies — and the export carries `registered_voters`, so
the auditor's twelfth check compares the authority's declaration
against the voter set it holds. `script/SetRegisteredVoterCount.s.sol`
is the operator script for the declaration (CI dry-runs it).

## Vote delegation (done)

A registered voter can lend their vote to another registered voter
in a single-choice election, instead of casting it themselves.
`delegateVote` records the loan with a proof whose fourth public
input is the delegate's identity commitment — the same "fourth input
is the statement payload" pattern the ballot functions use — and
spends no nullifier yet, so the delegator keeps the vote until the
delegate redeems it. `revokeDelegation` takes the loan back with a
second proof (fourth input zero) and the voter can vote directly
again. The delegate redeems with `castDelegatedVote`: one call casts
the delegate's own ballot plus every vote delegated to them, the
proof binding the (choice, delegate) pair via
`_bindChoiceDelegate` (keccak256 of the pair, reduced modulo the
alt_bn128 scalar field, like `_bindChoiceWeight`), and each redeemed
delegation spends its nullifier — so the delegator can neither vote
directly nor be redeemed twice.

One vote, one count, either way: while a loan stands, the delegator's
direct ballot reverts (`VoteIsDelegated`); a delegation to the
delegate's own nullifier cannot be redeemed (`SelfDelegation`); and
redemption is capped at 32 delegations per call (a larger delegation
redeems across several calls). Delegating is allowed from creation
until the window closes — before the window opens or mid-vote — but a
delegation that arrives after the delegate already voted stays
redeemable only until the delegator revokes it. Delegated ballots
chain on their counted choice, so the auditor recomputing the chain
from `BallotCast` events still matches (the binding lives in the
`DelegatedVotesCast` event and the delegation records). A clone
starts with no delegations, like it starts with no ballots.

Honest limitations: the delegation and delegated-ballot proofs need
their own circuit statements (a delegation statement and a
choice-plus-delegate statement) in a production setup — the same
placeholder-key caveat as the ballot proofs. And the contract does
not check that the delegate is registered: it holds no Merkle proof
for the delegate, so a delegation to an unregistered commitment can
never be redeemed (the delegate cannot prove membership when
redeeming) and must be revoked — delegate only to voters you know
are in the election's root. Off-chain,
`tools/voter_tool.py bind-choice-delegate` computes the bound
(choice, delegate) value a delegated ballot proves.

## Multi-winner top-k (done)

Every mode above elects one winner, but a council or a shortlist
needs the top k. `topWinners(electionId, k)` returns the top k
choices by tally in rank order, with their tallies, in any voting
mode — ballot counts in single/approval elections, Borda points in
ranked ones, weight in weighted ones — so the same call serves a
council election and a shortlist alike. Ties go to the
earliest-listed choice, like `results` and `leaderOf`, so the
multi-winner ranking can never disagree with the single-winner
view: top-1 is always the winner, and on a tie the earliest choice
takes the seat. `k` must be between 1 and the choice count
(`InvalidTopK`); k equal to the choice count returns the full
ranking. It is a view, so it reads live tallies before finalization
too — a dashboard can watch the race for the last seat as ballots
arrive — and after finalization it reports the frozen result.
Fourteen unit tests cover approval, ranked, weighted and single
elections, ties at the top and at the cutoff, bad k, unknown
elections, empty races and finalized elections; a fuzz invariant
pins every election's top-k to the ghost tallies (see the fuzz
section below), and `tools/voter_tool.py top-winners` mirrors the
ranking off-chain from an export. Demo step 20 elects a 3-seat
council from five candidates (Deimos 3, Ares 2, Phobos 2) and
reads the ranking live before finalization and again after it.

## Election archive (done)

After finalization, `tools/voter_tool.py archive` bundles one
election into a single self-contained JSON file: the result export,
the ballot list and the voter commitments, sealed with a keccak256
manifest over the canonical JSON of the three parts. The archive
carries public data only — voter secrets and nullifier secrets are
never copied in, so the file is safe to publish — and
`verify-archive` re-checks it from public data alone: manifest,
tallies, total, winner, finalization, duplicates, choice range,
voter root (weighted leaves in weighted mode), attestation hash and
ballot-chain head when the export anchors them, quorum and
registered-voter count when the export declares them. A tampered
archive fails even when each part still looks well-formed on its
own. One check an archive cannot do: whether every ballot came
from a registered voter, which needs the nullifier secrets — that
stays with `audit-results` and the authority's private voter set.
Fifteen pytest tests cover the round trip, weighted mode, every
tamper case and the CLI exit codes; a committed example lives in
`tools/fixtures/election-archive.example.json`.

## Election report (done)

`tools/voter_tool.py report` renders a publishable Markdown report
for one election: the result table (votes, or Borda points in ranked
mode, approvals in approval mode, weight in weighted mode — the unit
is labelled, never silently called "votes"), the winner or the top-k
ranking with `--seats`, turnout and quorum, and the verification
table with the attestation hash and ballot-chain head when the export
anchors them. Every figure is recomputed from the ballot list with
`compute_stats` / `top_winners` / `audit_results`, never copied from
the export — so a tampered export still shows the ballots' figures
and a FAIL verdict, and the command exits 1, so a bad report is never
silently published as clean. A cancelled election reports no winner;
an election that is not finalized reports the live leader and says
so. From an archive (`report --archive`, the election id is read
from the file) the report says plainly that the phantom-vote check
could not run from public data alone. Twelve pytest tests cover the
valid, tampered, cancelled, unfinalized, top-k, ranked and archive
paths and the CLI exit codes; a committed example lives in
`tools/fixtures/election-report.example.md`.

## Election comparison (done)

`tools/voter_tool.py compare` puts two elections side by side as
Markdown: a headline table (title, mode, status, choices, ballots,
turnout, quorum, winner, margin, verification) and a per-choice tally
table with the B−A delta when both elections share the mode and the
choice list. Each side takes the export triple (`--results-a` /
`--ballots-a` / `--voters-a`, `--election-id-a`) or an archive
(`--archive-a`, the election id read from the file), and the same for
side B; `--seats` ranks the top-k on each side instead of the winner.
Like the report, every figure is recomputed from the ballots by
`summarize_election`, never copied from the exports — so a tampered
export shows the ballots' figures and a FAIL verdict, and the command
exits 1, so a bad comparison is never silently published as clean. A
difference in winner, turnout or mode is a finding, not an error:
the verdict is MATCH when both sides verify and the winner matches,
DIFFER when they verify but differ, FAIL when either side fails
verification. A cancelled election has no winner to compare and
cannot verify as a finalized result (the audit's finalization check
is `finalized and not cancelled`), so it compares as FAIL with the
status row showing Cancelled. When the modes differ the tallies count
different units (votes vs Borda points, say), so the table shows both
tallies with no delta; when the choice lists differ there is no
per-choice table at all. Fourteen pytest tests cover the MATCH/DIFFER/
FAIL verdicts, the delta table, the mode and choice-list cases, the
cancelled and tampered sides, top-k and the CLI paths; a committed
example lives in `tools/fixtures/election-compare.example.md`.

## Election timeline (done)

`tools/voter_tool.py timeline` walks one election ballot by ballot as
Markdown: the created event, every ballot in chain order with the
running tallies and the leader after it, and the closing event — with
the quorum milestone (the first ballot that clears the quorum) and the
leader-change milestones underneath, and the verification table at the
end. Like the report and the comparison, every figure is recomputed
from the ballots by `timeline_events`, never copied from the export —
so a tampered export shows the ballots' figures and a FAIL verdict,
and the command exits 1. An invalid ballot — a duplicate nullifier, an
out-of-range choice, a bad weight — is listed in the table but never
counted, so its row shows the tallies unchanged. The timeline takes
the export triple (`--results` / `--ballots` / `--voters`,
`--election-id`) or an archive (`--archive`, the election id read from
the file), and from an archive it says plainly that the phantom-vote
check could not run from public data alone. The timeline carries no
wall-clock times: the export has none, so the events are numbered in
chain order and the output says so. Seventeen pytest tests cover the
running tallies and leader, the quorum and leader-change milestones,
the cancelled and unfinalized closings, the tampered export, the
invalid-ballot cases, ranked and weighted modes, the archive path and
the CLI paths; a committed example lives in
`tools/fixtures/election-timeline.example.md`.

## Election digest (done)

`tools/voter_tool.py digest` digests a whole run of elections at once
as Markdown: one row per election — title, mode, status, ballots,
turnout, quorum, winner and verification — with the totals by status
underneath and an ALL VERIFIED / SOME FAILED verdict. Each election
comes from an archive: repeat `--archive`, or point `--dir` at a folder
of archive files (every `*.json` in it, sorted by name; the same file
twice is read once). Two archives of the same election are rejected,
so ballots can never be double-counted, and a difference between
elections — different winners, different turnout — is a row in the
table, not an error: only a failed verification makes the verdict
SOME FAILED, and the digest names the failing elections. Like the
report, the comparison and the timeline, every figure is recomputed
from the ballots by `summarize_election`, never copied from the
export — so a tampered archive shows the ballots' figures and a SOME
FAILED verdict, and the command exits 1. From an archive the
phantom-vote check could not run, and the digest says so per
election. Twelve pytest tests cover the ordering and totals, the
failed-election verdict, the cancelled and unfinalized counts, the
empty and duplicate rejections, the title escaping, the top-k
winners, the fixture, and the CLI paths (archives, directory,
tampered archive, same file twice, missing inputs); a committed
example lives in `tools/fixtures/election-digest.example.md`.

## Ballot receipt verification (done)

`tools/voter_tool.py verify-receipt` verifies one ballot receipt in
full as Markdown: whether the receipt is in the published ballot
list, whether the ballot was actually counted, whether the election
finalized, and whether the nullifier belongs to a registered voter —
with the ballot's position and choice, and what the receipt proves
(the ballot is in the list and counted) and does not (it never names
the voter). The verdict is COUNTED, FOUND BUT NOT COUNTED, or NOT
FOUND, and the command exits 1 when any check fails. A duplicate
nullifier or an invalid choice is present but not counted: with two
copies of the same ballot neither copy can claim to be the one that
was counted, and an out-of-range choice never contributed to the
tally. The receipt can come from `--receipt` directly or from a JSON
file with `--receipt-file`; from an archive instead, `--archive`
reads the self-contained file and says plainly that the
registered-voter check could not run from it, and a failed archive
verification is warned about in the report and fails the exit code.
`check-receipt` stays the one-line presence check. Twenty-five pytest
tests cover the verification (counted, absent, wrong election,
duplicate nullifier, invalid choice, unfinalized, cancelled, phantom
nullifier, archive mode, bad receipts, election-id mismatch), the
report (all three verdicts, both not-counted explanations, the
archive note, ranked and weighted labels, title escaping, the
cancelled election), the fixture, and the CLI paths (export triple,
`--out` file, absent receipt, archive with receipt file, tampered
archive, mixed and missing inputs); a committed example lives in
`tools/fixtures/election-receipt.example.md`.

## Batch receipt verification (done)

`tools/voter_tool.py verify-receipts` verifies a whole batch of ballot
receipts at once as Markdown: one row per receipt (COUNTED, FOUND BUT
NOT COUNTED, or NOT FOUND, with the ballot's position and choice when
found), the per-verdict counts, and any receipt submitted twice in the
batch — the same receipt claimed by two entries, which one nullifier
cannot honestly produce. The verdict is ALL COUNTED only when every
receipt is COUNTED and the batch holds no duplicates, otherwise SOME
FAILED, and the command exits 1 when any receipt fails or is
duplicated. `--receipt` is repeatable; `--receipts` reads a file
holding `{"receipts": ["0x...", ...]}` or a bare list of receipts.
From an archive instead, `--archive` reads the self-contained file
and says plainly that the registered-voter check could not run from
it, and a failed archive verification is warned about in the report
and fails the exit code. `verify-receipt` stays the single-receipt
check. Twenty-one pytest tests cover the batch verification
(all-counted, mixed verdicts, duplicate submissions, empty list, bad
receipts, no voter set, cancelled election), the report (both
verdicts, the duplicates section, the archive note, title escaping),
the fixture, and the CLI paths (export triple with repeatable
`--receipt` and `--out` summary, `--receipts` file in both shapes,
mixed and duplicate batches, archive, tampered archive, mixed and
missing inputs); a committed example lives in
`tools/fixtures/election-receipts.example.md`.

## CSV export for auditors (done)

`tools/voter_tool.py export-csv` exports an election as CSV for
auditors: `ballots.csv` (one row per ballot — index, nullifier,
choice, choice label, weight, vote data, receipt) and `results.csv`
(one row per choice with the recomputed tallies and shares, plus a
TOTAL row), with a `summary.json` alongside (election, mode, status,
ballot and choice counts, the verification verdict and the failing
checks, the file list). The tallies are recomputed from the ballots,
never copied from the export, so a tampered export still shows the
ballots' figures; the files are written even when verification
fails, and the command exits 1 — a failed export is never mistaken
for a clean one. From an archive instead, `--archive` reads the
self-contained file and the summary says plainly that the
phantom-vote check could not run from it. A ballot whose vote data
cannot be derived (a ranking that is not a permutation, a weighted
ballot without a weight) is still exported with its vote-data and
receipt cells left blank; an out-of-range integer choice still
derives both, and it is the audit, not the export, that says it did
not count. Seventeen pytest tests cover the builders (rows and
receipts, comma escaping, ranked and weighted modes, the blank
derived cells, tampered exports, approval and Borda shares, empty
ballots), the CLI paths (export triple, archive, tampered archive,
mixed and missing inputs), the summary JSON on disk (cancelled
status, tampered triple), and the fixtures; committed examples live
in `tools/fixtures/election-1-ballots.example.csv` and
`tools/fixtures/election-1-results.example.csv`.

## Invariant fuzz tests + gas report (done)

- `test/ZkVotingHandler.sol` + `test/ZkVotingInvariants.t.sol` —
  stateful fuzz over the whole system (registry, nullifiers,
  elections, ballots): 29 invariants, 256 runs x depth 100,
  25,600 handler calls per invariant, 0 reverts. The handler only
  issues guarded calls (`fail_on_revert = true`). Invariants pin
  down: tallies sum to totalVotes and match the spent-nullifier
  count, finalized tallies never change, the winner is the first
  max tally, the registry enumerates exactly the ghost set in
  order, every voter root equals its creation snapshot, nullifiers
  stay scoped per election, cancelled elections never finalize and
  their tallies stay frozen, voting ends only move forward, the
  pinned verifier, the quorum and the voter root always match their
  ghosts — and,
  for approval elections, the tallies sum to between totalVotes and
  totalVotes * choices with no tally above totalVotes, and the
  on-chain mode always matches the ghost mode. A 16th invariant pins
  every stored results attestation to the hash recomputed from the
  ghost state, so the anchor always matches the result it claims
  to anchor. A 17th pins every election's ballot-chain head to the
  ghost chain recomputed from the ballots the handler cast, in cast
  order — so no ballot is ever counted without being chained. An
  18th pins the on-chain pause flag to the ghost flag the handler
  flips, a 19th pins every clone's configuration to what its
  source held at clone time — so a re-run always starts from exactly
  the same rules as the election it was cloned from — a 20th pins
  the paginated id listing to the dense range
  `1 .. electionsCreated`, in creation order, pages included, a 21st
  pins every election's challenge period to its ghost period, and a
  22nd pins every finalized election to its challenge window: it was
  only finalized at or after `votingEnd + challengePeriod`. A 23rd
  pins every election's declared registered-voter count to its ghost
  count, a 24th pins every election's turnout to the ghost total,
  count and recomputed basis points, and a 25th pins every election's
  live leader, runner-up and margin to the ghost tallies, in every
  mode — and the clone invariant checks the registered-voter count
  snapshot too. A 26th pins every delegation to its ghost record, a
  27th pins every redeemed delegation's nullifier to spent, and a
  28th pins every live (unredeemed) delegation's nullifier to
  unspent — delegation lends the vote without spending it. A 29th
  pins every election's top-k, for every k, to the ghost tallies —
  so a council or shortlist read can never disagree with the
  ballots that produced it.
- `docs/gas-report.md` — contract sizes (all under the EIP-170
  24,576-byte limit; `ZkVoting` is 22,485 bytes runtime), full-system
  deployment at 6,419,282 gas, and happy-path call costs. Ballot gas
  is measured against `MockVerifier`; a real `Groth16Verifier`
  ballot adds the `ecPairing` precompile on top.

## Quick start

```bash
forge build
forge test
```

Deploy the registries (simulation without `--broadcast`):

```bash
forge script script/Deploy.s.sol
```

Create an election from the command line — plan it with the voter
tool (it computes the root and prints the exact command), then run
the script it prints:

```bash
python3 tools/voter_tool.py plan-election --voters tools/fixtures/voter-set.json \
  --title "Best Mars Rover" --choices "Red Rover,Blue Rover" --start +1h --end +25h
TITLE='Best Mars Rover' CHOICES='Red Rover,Blue Rover' VOTER_ROOT='0x...' \
  MODE='single' REGISTRATION_DEADLINE='...' VOTING_START='...' VOTING_END='...' \
  forge script script/CreateElection.s.sol
# election created:  1
```

See `docs/operator-runbook.md` for the full operator flow
(registration, root cross-check, voting, finalize, audit).

Run the end-to-end voting demo — registers 3 sample voters, creates an
election with a quorum of 2, casts two ballots, shows the double-vote rejection, then
finalizes and prints the tally:

```bash
forge script script/Demo.s.sol
# registered voters:      3
# election created:       1
# quorum set:             2
# ballots in election 1:  1
# double vote rejected:  nullifier already spent
# ballots in election 1:  2
# final tally Red Rover:  1
# final tally Blue Rover: 1
# total votes:            2
# quorum met:             true
# winning choice:         0
# finalized:              true
# approval election:      2
# approval ballots:       2
# approval tally Red:     1
# approval tally Blue:    1
# approval tally Green:   2
# approval total votes:   2
# approval winner:        2
# approval finalized:     true
# ranked election:        3
# ranked ballots:         3
# ranked tally Red:       2
# ranked tally Blue:      4
# ranked tally Green:     3
# ranked total votes:     3
# ranked winner:          1
# ranked finalized:       true
```

## Tests

308 Foundry tests green: identity scheme (11), voter registry (13),
nullifier registry (9), verifiers (9), Merkle (7), election lifecycle (47),
approval voting (15), ranked voting (16), instant runoff (9), weighted voting (18),
voter-root fix (8), results attestation (12), ballot chain (11), export results (1),
off-chain tooling cross-check (7), emergency pause (7), election cloning (10),
election discovery (7), challenge window (12), turnout stats (13),
vote delegation (23), multi-winner top-k (14), system invariants (29, stateful fuzz:
256 runs x depth 100); plus 229 pytest tests for the Python tooling.

## License

MIT
