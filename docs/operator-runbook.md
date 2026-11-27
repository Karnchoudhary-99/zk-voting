# Operator runbook — running an election

Step-by-step for the election authority (the contract owner). Every
step names the tool that does it; the demo script
(`script/Demo.s.sol`) runs the whole flow locally if you want to
rehearse it first.

## 0. Deploy

```sh
forge script script/Deploy.s.sol --broadcast --rpc-url <url>
```

This deploys `VoterRegistry`, `NullifierRegistry`, the verifier and
`ZkVoting`, and transfers nullifier-registry ownership to `ZkVoting`
(only the voting contract can spend nullifiers). Record the deployed
addresses — every later step needs the `ZkVoting` address.

## 1. Register voters

Generate the voter set off-chain and register the commitments:

```sh
python3 tools/voter_tool.py gen-identities --count 50 --out voters.json
```

Register the commitments with `VoterRegistry` (batch register — see
`VoterRegistry.register` / `registerBatch` in `src/VoterRegistry.sol`).
Keep `voters.json` private: it holds the secrets that let each voter
vote. Distribute each voter their own `secret` + `nullifier_secret`
over a private channel, never on-chain.

## 2. Build and cross-check the voter root

```sh
python3 tools/voter_tool.py root --voters voters.json
forge script script/ExportRoot.s.sol --tc ExportRoot --sig "run(string)" voters.json
```

The two roots must match. If they do not, stop — the tool and the
contracts disagree, and an election created with the wrong root
admits nobody. (The mismatch would also be caught by
`test/OffchainTooling.t.sol`, which pins the tool to the contracts.)
If the election is already created but has not opened yet, fix the
root instead of starting over: `setElectionVoterRoot(electionId,
newRoot)` (or `script/FixVoterRoot.s.sol`) — see step 5.

## 3. Create the election

Call `ZkVoting.createElection` with the title, choices (2–16), the
root, and the window (`registrationDeadline <= votingStart <
votingEnd`, end in the future). The voter set is snapshotted at this
point: registrations after creation do not change the election's
root. Note the returned election id.

From the command line, plan the election first and run the script
it prints — the plan is the review step, the script is the action:

```sh
python3 tools/voter_tool.py plan-election --voters voters.json \
  --title "Best Mars Rover" --choices "Red Rover,Blue Rover" \
  --start +1h --end +25h
# -> prints the plan JSON, including the forge_command
TITLE='Best Mars Rover' CHOICES='Red Rover,Blue Rover' \
  VOTER_ROOT='0x...' MODE='single' \
  REGISTRATION_DEADLINE='...' VOTING_START='...' VOTING_END='...' \
  forge script script/CreateElection.s.sol
```

`plan-election` computes the root (weighted leaves for
`--mode weighted`), validates the window, and prints the exact
command; `CreateElection.s.sol` creates the election on the
deployed contract when `ZKVOTING` is set, or deploys a fresh
system (MockVerifier) when it is not — so the same command
dry-runs in simulation before you add `--broadcast` and a funded
`--private-key` for a live network. Check the printed election
id and mode before announcing the election: `getElection(id)`
shows the stored root, window and choices.

For an approval election — where each voter approves any subset of
the choices instead of picking one — call
`createApprovalElection` with the same arguments instead. The mode
is fixed at creation and never changes: `castVote` only works on
single-choice elections and `castApprovalVote` only on approval
ones, so a ballot can never be counted under the wrong rules. In an
approval election the winner is the choice with the most approvals
(ties to the earliest-listed choice), and the quorum counts ballots,
not approvals.

For a ranked election — where each voter ranks every choice instead
of picking one — call `createRankedElection` with the same arguments
instead. The mode is fixed at creation and never changes:
`castRankedVote` only works on ranked elections, and `castVote` /
`castApprovalVote` reject them, so a ballot can never be counted
under the wrong rules. In a ranked election the winner is the choice
with the highest Borda score (ties to the earliest-listed choice),
and the quorum counts ballots, not points. The instant-runoff winner
is a separate read-only view (`irvWinner`) recomputed from the
stored ranked ballots — it can disagree with the Borda winner, and
when it does the Borda winner is still the finalized result; never
announce the IRV winner as the election result.

For a weighted election — where each voter counts at their weight
(a token balance, a stake, a share count) — call
`createWeightedElection` with the same arguments instead, but build
the voter root over weighted leaves: `Identity.computeWeightedLeaf`
of each commitment and its weight (`python3 tools/voter_tool.py
weighted-leaf --commitment 0x... --weight 3`, or generate the set
with `gen-identities --random-weights`). A root over bare
commitments has no weight for the proof to bind, and every weighted
ballot would fail verification in a real circuit. The mode is fixed
at creation and never changes: `castWeightedVote` only works on
weighted elections, and the other three cast functions reject them.
In a weighted election the winner is the choice with the highest
weighted tally (ties to the earliest-listed choice), and the quorum
counts ballots, not weight. Publish the (commitment, weight) pairs
with the election: weights are assigned by you at registration, so
they are only as trustworthy as that published set.

If the election needs a minimum turnout, set it now with
`setQuorum(electionId, quorum)` — owner-only, only before the
voting window opens, `0` means no requirement. A quorum that is
already impossible (higher than the registered voter count) can
never be met: dry-run the turnout first with
`python3 tools/voter_tool.py simulate-election --voters <n>
--choices <c> --turnout <expected> --quorum <q> ...`, which exits
non-zero when the simulated turnout falls short.

If the result should wait for an audit before it becomes final,
set a challenge period now with `setChallengePeriod(electionId,
seconds)` — owner-only, only before the voting window opens, `0`
means no delay, max 365 days. While the window is open (from
`votingEnd` until `votingEnd + challengePeriod`), `finalize`
reverts with `ChallengeWindowOpen`; the delay is cooling-off time
for auditors to check the ballots and the tally against the chain,
and the recovery for a bad tally found in it is `cancelElection`
(step 5), not an early finalize. Read the earliest finalize time
with `finalizeAt(electionId)`:

```sh
ELECTION_ID=<id> CHALLENGE_PERIOD=86400 \
  ZKVOTING=0x... forge script script/SetChallengePeriod.s.sol
```

If dashboards should report turnout, declare the voter count now
with `setRegisteredVoterCount(electionId, count)` — owner-only, only
before the voting window opens, `0` means undeclared. Declare it
from the voter set the root was actually built over: the contract
cannot count a Merkle root's leaves, so the count is your word, and
an understated count reports turnout over 100% rather than being
capped — the overrun is the visible signal the declaration was
wrong. The count never gates voting or finalization, so a wrong
count can only misstate the stat. Read turnout live any time with
`turnoutOf(electionId)` (ballots cast, declared count, basis
points) and the race with `leaderOf(electionId)` (leader, its votes,
the runner-up, the margin):

```sh
ELECTION_ID=<id> REGISTERED_VOTERS=3 \
  ZKVOTING=0x... forge script script/SetRegisteredVoterCount.s.sol
```

## 4. Voting opens

Voters cast ballots with `castVote(electionId, nullifier, choice,
proof...)`. The nullifier comes from
`python3 tools/voter_tool.py nullifier --nullifier-secret <s>
--election-id <id>`; the proof is produced by the ZK circuit (not in
this repo — see `docs/threat-model.md` on the placeholder verifier
key). A second ballot from the same identity reuses the nullifier
and reverts.

In an approval election voters call `castApprovalVote(electionId,
nullifier, approvals, proof...)` instead, where `approvals` is a
bitmask: bit `i` set approves choice `i` (at least one bit set, no
bits above the choice count — an empty mask or an out-of-range bit
reverts with `InvalidApprovals`). The bitmask is the proof's fourth
public input, so the proof binds the ballot to the approved set.

In a ranked election voters call `castRankedVote(electionId,
nullifier, ranking, proof...)` instead, where `ranking` lists every
choice exactly once, most preferred first. Each rank position scores
Borda points (`n - 1` for the top rank, down to 0 for the last); a
short ranking, a duplicate, or an out-of-range choice reverts with
`InvalidRanking`. The ranking packs into the proof's fourth public
input (4 bits per rank position, top rank lowest nibble — compute it
with `python3 tools/voter_tool.py pack-ranking --ranking 2,0,1`), so
the proof binds the ballot to the exact ranking.

In a weighted election voters call `castWeightedVote(electionId,
nullifier, choice, weight, proof...)` instead, where `weight` is
the voter's registered weight for this election (the one bound
into their leaf). The choice's tally grows by the weight while
`totalVotes` counts the ballot once; a zero weight reverts with
`ZeroWeight`. The choice and weight are bound together in the
proof's fourth public input as keccak256(choice, weight) reduced
modulo the alt_bn128 scalar field, so the proof covers exactly the
(choice, weight) pair being cast. Both events fire: `BallotCast`
(the choice) and `WeightedBallotCast` (choice + weight) — collect
the weighted ballots from `WeightedBallotCast` for the audit.

## 5. During voting

- **Low turnout:** `extendVotingWindow(electionId, newEnd)` moves the
  end later (owner-only, forward-only, only while voting is open).
  This is also the recovery when `finalize` will fail on quorum:
  extend, collect more ballots, then finalize.
- **Wrong voter root** (stale voter set, a voter registered after
  the snapshot, a revoked voter still in the root): if the election
  has not opened yet, fix it — `setElectionVoterRoot(electionId,
  newRoot)`, or `ELECTION_ID=… VOTER_ROOT=0x… forge script
  script/FixVoterRoot.s.sol` (add `ZKVOTING=0x…` for a live
  deployment). Cross-check the new root against the voter set first
  (step 2): the contract only rejects a zero root. Once voting has
  opened the root is frozen and the fix reverts — then cancel (below)
  and start over.
- **Something else is wrong** (wrong choices, wrong window):
  `cancelElection(electionId)` stops the election. It is one-way —
  no further ballots, no finalize. Announce the cancellation and
  start over at step 3 with a new election id.
- **Emergency pause** (verifier bug, bad circuit deployment, or a
  compromised operator key discovered mid-vote): `pause()` halts
  ballot casting across *every* election at once — all five cast
  functions revert while paused, and no ballot is accepted anywhere.
  Nothing already cast is touched, and finalize, cancel, extend and
  attest keep working while paused, so triage the problem first
  (swap the default verifier with `setVerifier`, cancel the broken
  election, or fix the deployment), then extend any voting window
  the pause cut short — windows keep running down in real time
  while paused — and only then `unpause()` to resume voting. A
  ballot attempted during the pause spends no nullifier, so the
  voter can still cast it after the resume. Read the flag with
  `paused()` before announcing that voting is open again.
- **Nothing else to do.** The authority cannot see who voted, change
  a tally, or end voting early — `finalize` only works after
  `votingEnd`.
- **Vote delegation is voter-driven, not operator work.** Voters
  lend their votes with `delegateVote` and take them back with
  `revokeDelegation`; the delegate redeems with `castDelegatedVote`.
  The operator does nothing for it — but if a voter reports a
  delegation that can never be redeemed, check whether the delegate
  is actually in the election's voter root: the contract does not
  check that, so a delegation to an unregistered commitment stays
  stranded until the delegator revokes it and votes directly.

## 6. Finalize, attest, and publish results

After `votingEnd`, call `finalize(electionId)`, then read
`results(electionId)` (tallies, total, winner, finalized flag). Ties
go to the earliest-listed choice. If the election has a quorum and
turnout fell short, `finalize` reverts with `QuorumNotMet` — check
`quorumMet(electionId)` first; extend the window for more ballots
(step 5) or cancel the election if the bar cannot be met. If the
election has a challenge period, `finalize` also reverts with
`ChallengeWindowOpen` until `votingEnd + challengePeriod` — check
`finalizeAt(electionId)` first; the window is audit time, and a bad
tally found in it is handled by cancelling the election, not by
finalizing early.

Once finalized, anchor the result on-chain before publishing it:

```sh
ZKVOTING=<deployed address> ELECTION_ID=<id> \
  forge script script/AttestResults.s.sol --broadcast
```

`attestResults` is owner-only and one-shot (a second call reverts
`ResultsAlreadyAttested`); attesting before finalization reverts
`NotFinalized`. The anchor is the hash of the finalized result
(election id, mode, voter root, tallies, total, winner, quorum) —
check it against the tool's computation before trusting it:

```sh
python3 tools/voter_tool.py attestation-hash --results exports/election-<id>-results.json
```

Publish the tally alongside the `BallotCast` events so anyone can audit it:

```sh
ZK_VOTING=<deployed address> ELECTION_ID=<id> \
  forge script script/ExportResults.s.sol --rpc-url <url>
# collect BallotCast events into exports/election-<id>-ballots.json
python3 tools/voter_tool.py audit-results \
  --results exports/election-<id>-results.json \
  --ballots exports/election-<id>-ballots.json \
  --voters <voter-set.json> --election-id <id>
```

The audit recomputes the tally from the ballots and checks it against
the exported on-chain result, the voter root against the voter set,
and every ballot's nullifier against a registered voter (12 checks,
exit non-zero on any failure — the 9th is the quorum check: the
recomputed total must meet the quorum the export carries — the 10th
is the attestation check: the hash recomputed from the exported
fields must match the on-chain anchor, when the election was
attested — the 11th is the ballot-chain check: the head
recomputed from the ballot list, in cast order, must match the
`ballot_chain_head` the export carries, when the election has
ballots — and the 12th is the registered-voter check: the
`registered_voters` the export carries must match the voter set,
when the election declared one). A failed audit does not say which side
is wrong — the export, the ballot list, or the voter set — only that
they disagree: stop, find the mismatch, and do not publish until it
passes. The quick tally-only check (`audit --ballots ballots.json
--choices <n>`) still works for a fast recompute without the export.
For an approval election, pass `--mode approval` to both `audit`
and `audit-results`: the ballot `choice` values are bitmasks, and
the audit recomputes the tallies from the set bits (and counts
ballots, not approvals, toward the total and the quorum). For a
ranked election, pass `--mode ranked`: the ballot `choice` values
are ranking lists, and the audit recomputes the tallies as Borda
scores (and counts ballots, not points, toward the total and the
quorum). For a weighted election, pass `--mode weighted`: the
ballots carry a `weight` each (from `WeightedBallotCast`), the
audit recomputes the tallies as weighted sums (and counts ballots,
not weight, toward the total and the quorum), and the exported
voter root must be the Merkle root of the weighted leaves — a root
over bare commitments fails the audit, exactly as it should.

For the public report, print the turnout and race stats from the
same export (recomputed from the ballots, never trusting the
export's tallies):

```sh
python3 tools/voter_tool.py stats \
  --results exports/election-<id>-results.json \
  --ballots exports/election-<id>-ballots.json \
  --voters <voter-set.json> --election-id <id>
# -> ballots cast, registered voters, turnout in basis points and
#    percent, per-choice votes and shares, leader and margin, quorum.
```

When the election fills several seats (a council, a shortlist),
read the top-k ranking the same way — live before finalization
from `topWinners(electionId, k)` on-chain, or after the fact from
the export:

```sh
python3 tools/voter_tool.py top-winners \
  --results exports/election-<id>-results.json \
  --ballots exports/election-<id>-ballots.json \
  --voters <voter-set.json> --election-id <id> --seats <k>
# -> the top-k choices in rank order with names and votes, the
#    cutoff tally, and the gap over the best non-winner (null when
#    k covers every choice) — so a close race for the last seat is
#    visible in the report. Ties go to the earliest-listed choice,
#    like the winner, so the ranking can never disagree with
#    `results` about who is ahead.
```

Archive the election for the record — one file an auditor can take
away and verify without the repo, the voter file or a node:

```sh
python3 tools/voter_tool.py archive \
  --results exports/election-<id>-results.json \
  --ballots exports/election-<id>-ballots.json --voters <voter-set.json> \
  --election-id <id> --out election-<id>-archive.json
python3 tools/voter_tool.py verify-archive --archive election-<id>-archive.json
# -> valid: true, with the per-check verdicts (manifest, tallies,
#    total, winner, finalization, duplicates, choice range, voter
#    root, attestation, ballot chain, quorum, registered voters).
#    The archive holds commitments only — no voter secrets — so it is
#    safe to publish. It cannot re-check that every ballot came from
#    a registered voter (that needs the nullifier secrets); run the
#    full `audit-results` with the private voter set for that check.
```

Publish the result as a Markdown report for the record or the
public — the result table, the winner (or the top-k ranking with
`--seats`), turnout and quorum, and the verification table, all
recomputed from the ballots rather than copied from the export:

```sh
python3 tools/voter_tool.py report \
  --results exports/election-<id>-results.json \
  --ballots exports/election-<id>-ballots.json --voters <voter-set.json> \
  --election-id <id> --out election-<id>-report.md
# -> # Election report: ... with a PASS/FAIL verdict (exit 1 on FAIL,
#    so a bad report is never silently published as clean). From an
#    archive instead: `report --archive election-<id>-archive.json`
#    (the election id is read from the archive) — the report then
#    says plainly that the phantom-vote check could not run from
#    public data alone.
```

Compare two elections side by side — a re-run against its source, or
two rounds of a council — as one Markdown comparison: the headline
table (title, mode, status, choices, ballots, turnout, quorum,
winner, margin, verification) and the per-choice tally table with the
B−A delta when both sides share the mode and the choice list. Each
side takes the export triple or an archive, and `--seats` ranks the
top-k on each side instead of the winner:

```sh
python3 tools/voter_tool.py compare \
  --results-a exports/election-<id>-results.json \
  --ballots-a exports/election-<id>-ballots.json --voters-a <voter-set.json> \
  --election-id-a <id> --archive-b election-<id>-archive.json
# -> # Election comparison: ... with a MATCH/DIFFER/FAIL verdict
#    (exit 1 on FAIL — a tampered export shows the ballots' figures
#    and FAILs, so a bad comparison is never silently published as
#    clean; a difference in winner or turnout is a finding, verdict
#    DIFFER, not an error). A cancelled election has no winner and
#    cannot verify as a finalized result, so it compares as FAIL.
#    Different modes mean different tally units, so no delta is
#    shown; different choice lists mean no per-choice table.
```

Walk the election ballot by ballot as a Markdown timeline — the
created event, every ballot in chain order with the running tallies
and the leader after it, and the closing event — with the quorum and
leader-change milestones underneath and the verification table at
the end. Every figure is recomputed from the ballots, never copied
from the export, and an invalid ballot (a duplicate nullifier, an
out-of-range choice, a bad weight) is listed but never counted:

```sh
python3 tools/voter_tool.py timeline \
  --results exports/election-<id>-results.json \
  --ballots exports/election-<id>-ballots.json --voters <voter-set.json> \
  --election-id <id> --out election-<id>-timeline.md
# -> # Election timeline: ... with a PASS/FAIL verdict (exit 1 on
#    FAIL). From an archive instead: `timeline --archive
#    election-<id>-archive.json` (the election id is read from the
#    archive) — the timeline then says plainly that the
#    phantom-vote check could not run from public data alone. The
#    timeline carries no wall-clock times: the export has none, so
#    the events are numbered in chain order and the output says so.
```

Digest a whole run of elections at once — one row per election (title,
mode, status, ballots, turnout, quorum, winner, verification), the
totals by status underneath, and an ALL VERIFIED / SOME FAILED verdict.
Each election comes from an archive: repeat `--archive`, or point
`--dir` at a folder of archive files (every `*.json` in it, sorted by
name; the same file twice is read once). Two archives of the same
election are rejected, so ballots can never be double-counted. Every
figure is recomputed from the ballots, never copied from the export,
so a tampered archive shows the ballots' figures and a SOME FAILED
verdict (exit 1); a difference between elections is a row in the
table, not an error. From an archive the phantom-vote check could not
run, and the digest says so per election:

```sh
python3 tools/voter_tool.py digest \
  --archive election-1-archive.json --archive election-2-archive.json \
  --out elections-digest.md
python3 tools/voter_tool.py digest --dir archives/
# -> # Election digest: ... with an ALL VERIFIED / SOME FAILED verdict
#    (exit 1 on SOME FAILED). A committed example lives in
#    tools/fixtures/election-digest.example.md.
```

Verify one ballot receipt in full — whether it is in the published
ballot list, whether the ballot was actually counted (a duplicate
nullifier or an invalid choice is present but not counted), whether
the election finalized, and whether the nullifier belongs to a
registered voter — with the ballot's position and choice, and what
the receipt proves and does not (it never names the voter). The
verdict is COUNTED, FOUND BUT NOT COUNTED, or NOT FOUND (exit 1).
`--receipt` takes the hex directly; `--receipt-file` reads
`{"receipt": "0x..."}` instead. From an archive instead, `--archive`
reads the self-contained file and says plainly that the
registered-voter check could not run from it; a failed archive
verification is warned about in the report and fails the exit code:

```sh
python3 tools/voter_tool.py verify-receipt \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --receipt 0x... --out election-1-receipt.md
python3 tools/voter_tool.py verify-receipt --archive election-1-archive.json \
  --receipt-file receipt.json
# -> # Ballot receipt verification: ... with a COUNTED / FOUND BUT NOT
#    COUNTED / NOT FOUND verdict (exit 1 when any check fails). A
#    committed example lives in
#    tools/fixtures/election-receipt.example.md.
```

When several voters ask at once, verify the whole batch in one run —
one row per receipt (COUNTED, FOUND BUT NOT COUNTED, or NOT FOUND,
with the ballot's position and choice when found), the per-verdict
counts, and any receipt submitted twice in the batch (one nullifier
cannot honestly produce the same receipt twice). The verdict is ALL
COUNTED only when every receipt is COUNTED and the batch holds no
duplicates, otherwise SOME FAILED (exit 1). `--receipt` is repeatable;
`--receipts` reads a file holding `{"receipts": ["0x...", ...]}` or a
bare list. From an archive instead, `--archive` reads the
self-contained file and says plainly that the registered-voter check
could not run from it; a failed archive verification is warned about
in the report and fails the exit code:

```sh
python3 tools/voter_tool.py verify-receipts \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --receipt 0x... --receipt 0x... --out election-1-receipts.md
python3 tools/voter_tool.py verify-receipts --archive election-1-archive.json \
  --receipts receipts.json
# -> # Batch ballot receipt verification: ... with an ALL COUNTED /
#    SOME FAILED verdict (exit 1 when any receipt fails or is
#    duplicated). A committed example lives in
#    tools/fixtures/election-receipts.example.md.
```

Export an election as CSV for auditors — `ballots.csv` (one row per
ballot: index, nullifier, choice, choice label, weight, vote data,
receipt) and `results.csv` (one row per choice with the recomputed
tallies and shares, plus a TOTAL row), with a `summary.json`
alongside (election, mode, status, counts, the verification verdict
and the failing checks, the file list). The tallies are recomputed
from the ballots, never copied from the export, so a tampered export
still shows the ballots' figures; the files are written even when
verification fails, and the command exits 1. From an archive
instead, `--archive` reads the self-contained file and the summary
says plainly that the phantom-vote check could not run from it:

```sh
python3 tools/voter_tool.py export-csv \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --out-dir election-1-csv
python3 tools/voter_tool.py export-csv --archive election-1-archive.json \
  --out-dir election-1-csv
# -> {"out_dir": "election-1-csv", "election_id": 1, ... "valid": true}
#    Committed examples live in
#    tools/fixtures/election-1-ballots.example.csv and
#    tools/fixtures/election-1-results.example.csv.
```

## 7. Re-run an election (clone)

A finished or cancelled election can be re-run without retyping
its configuration: `cloneElection` copies the source's choices,
voter root, pinned verifier, mode, quorum, challenge period and
registered-voter count into
a fresh election with a new title and window. The clone starts empty — zero tallies,
no ballots, its own ballot-chain genesis — so the re-run never
inherits the source's votes, and voters who voted in the source can
vote again (nullifiers are per-election). The source is untouched:
cloning a finalized election does not un-finalize it.

```sh
SOURCE_ID=1 TITLE="Best Mars Rover - rerun" \
  VOTING_START_HOURS=0 VOTING_DURATION_HOURS=24 \
  ZKVOTING=0x... forge script script/CloneElection.s.sol
# -> prints the clone's id and its copied config; check the quorum,
#    verifier, mode, challenge period and registered-voter count
#    match the source before anyone votes in it.
```

Without `ZKVOTING` the script deploys a fresh system, runs a
two-voter election to a finish and clones it — a dry run of the
whole re-run flow. With `--broadcast` (and a funded `--private-key`)
the same command clones on a live network. Treat a clone like a
new election afterwards: same sections 4–6 (voting, finalize,
attest, publish) apply, and the audit runs against the clone's own
export.

## 8. List the elections

Election ids are dense from 1 — nothing is ever deleted — so the
operator lists them with `getElectionIds(offset, limit)` and fetches
details only for the ids needed. `getElectionIds(0, electionCount())`
lists every election; a limit that runs past the end is clamped, and
an offset past the end returns an empty array.

```sh
ZKVOTING=0x... forge script script/ListElections.s.sol
# -> one row per election: id, title, mode (0 single, 1 approval,
#    2 ranked, 3 weighted), finalized/cancelled, total votes, winner
#    and tallies. PAGE_SIZE=1 pages one id at a time.
```

Without `ZKVOTING` the script deploys a fresh system with two
elections (single + approval) and lists those — a dry run of the
listing itself. The listing is read-only: it changes no state, so
it needs no broadcast and no key. Use it before creating a new
election (check the next id and that no live election duplicates
the one about to be created) and before an audit (list first, then
export the election id you mean).

## Incidents

| Situation | Response |
| --- | --- |
| Wrong root / choices / window, voting not started | `cancelElection`, create a new election (new id). |
| Need to re-run a finished or cancelled election | `cloneElection` (or `script/CloneElection.s.sol`) — copies the config into a fresh election with a new window; voters vote again under fresh nullifiers. |
| Verifier bug / bad circuit / compromised key found mid-vote | `pause()` to halt all ballots at once, triage (swap the default verifier, cancel the broken election, or fix the deployment), extend any window the pause cut short, then `unpause()`. Ballots attempted during the pause spent no nullifier. |
| Wrong root discovered mid-vote | `cancelElection` — ballots already cast stay in the tally for the record, but the election has no winner. |
| Turnout too low | `extendVotingWindow` to a later end. |
| Turnout below quorum at finalize | `finalize` reverts (`QuorumNotMet`): `extendVotingWindow` to collect more ballots, then finalize; or `cancelElection` if the bar cannot be met. |
| Attestation check fails in the audit | The export was tampered with, or the wrong election was exported: re-export from the chain, recompute with `attestation-hash`, and do not publish until the audit passes. The anchor itself cannot be fixed — attesting is one-shot — so a wrong anchor means the export is wrong, not the chain. |
| Owner key lost | No recovery: no new elections, no finalize, no cancel. Keep the owner key in a multisig (see `docs/threat-model.md`). |
| Verifier key compromised | `setVerifier` to a verifier built from a fresh trusted setup. |
