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

## 3. Create the election

Call `ZkVoting.createElection` with the title, choices (2–16), the
root, and the window (`registrationDeadline <= votingStart <
votingEnd`, end in the future). The voter set is snapshotted at this
point: registrations after creation do not change the election's
root. Note the returned election id.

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
and the quorum counts ballots, not points.

If the election needs a minimum turnout, set it now with
`setQuorum(electionId, quorum)` — owner-only, only before the
voting window opens, `0` means no requirement. A quorum that is
already impossible (higher than the registered voter count) can
never be met: dry-run the turnout first with
`python3 tools/voter_tool.py simulate-election --voters <n>
--choices <c> --turnout <expected> --quorum <q> ...`, which exits
non-zero when the simulated turnout falls short.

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

## 5. During voting

- **Low turnout:** `extendVotingWindow(electionId, newEnd)` moves the
  end later (owner-only, forward-only, only while voting is open).
  This is also the recovery when `finalize` will fail on quorum:
  extend, collect more ballots, then finalize.
- **Something is wrong** (wrong root, wrong choices, wrong window):
  `cancelElection(electionId)` stops the election. It is one-way —
  no further ballots, no finalize. Announce the cancellation and
  start over at step 3 with a new election id.
- **Nothing else to do.** The authority cannot see who voted, change
  a tally, or end voting early — `finalize` only works after
  `votingEnd`.

## 6. Finalize and publish results

After `votingEnd`, call `finalize(electionId)`, then read
`results(electionId)` (tallies, total, winner, finalized flag). Ties
go to the earliest-listed choice. If the election has a quorum and
turnout fell short, `finalize` reverts with `QuorumNotMet` — check
`quorumMet(electionId)` first; extend the window for more ballots
(step 5) or cancel the election if the bar cannot be met. Publish the tally alongside the
`BallotCast` events so anyone can audit it:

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
and every ballot's nullifier against a registered voter (9 checks,
exit non-zero on any failure — the 9th is the quorum check: the
recomputed total must meet the quorum the export carries). A failed audit does not say which side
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
quorum).

## Incidents

| Situation | Response |
| --- | --- |
| Wrong root / choices / window, voting not started | `cancelElection`, create a new election (new id). |
| Wrong root discovered mid-vote | `cancelElection` — ballots already cast stay in the tally for the record, but the election has no winner. |
| Turnout too low | `extendVotingWindow` to a later end. |
| Turnout below quorum at finalize | `finalize` reverts (`QuorumNotMet`): `extendVotingWindow` to collect more ballots, then finalize; or `cancelElection` if the bar cannot be met. |
| Owner key lost | No recovery: no new elections, no finalize, no cancel. Keep the owner key in a multisig (see `docs/threat-model.md`). |
| Verifier key compromised | `setVerifier` to a verifier built from a fresh trusted setup. |
