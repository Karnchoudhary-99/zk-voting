# Off-chain voter tooling

`voter_tool.py` is the election authority's off-chain companion to the
contracts: it builds voter sets, Merkle roots and proofs, and audits
tallies — using exactly the same computations as `src/Identity.sol`
and `src/Merkle.sol`. It is dependency-free pure Python 3 (its Keccak-256
is implemented in the file, because the stdlib only ships NIST SHA-3,
which differs from Keccak).

## End-to-end: run an election's voter setup

```sh
# 1. Generate 5 voter identities (seeded => reproducible, for a demo;
#    omit --seed for real randomness).
python3 tools/voter_tool.py gen-identities --count 5 --seed 42 --out voters.json

# 2. Compute the voter root and pass it to ZkVoting.createElection.
python3 tools/voter_tool.py root --voters voters.json

# 3. Cross-check that root with the on-chain library before creating
#    the election (no node needed — pure computation).
forge script script/ExportRoot.s.sol --tc ExportRoot --sig "run(string)" voters.json

# 4. Hand each voter their membership proof (index = their position in
#    the file); the voter needs it for the ZK circuit's private inputs.
python3 tools/voter_tool.py proof --voters voters.json --index 0

# 5. After the election, audit the tally from the BallotCast events:
#    ballots.json is {"ballots": [{"nullifier": "0x...", "choice": 0}]}.
python3 tools/voter_tool.py audit --ballots ballots.json --choices 2

# 6. For the full independent audit, export the on-chain result and
#    check it against the ballots and the voter set (12 checks:
#    tallies, total, winner, finalization, duplicates, choice range,
#    voter root, every ballot from a registered voter, the quorum —
#    the recomputed total must meet the quorum the export carries —
#    the attestation: the hash recomputed from the exported
#    fields must match the on-chain anchor when the election was
#    attested — the ballot chain: the head recomputed from the
#    ballot list, in cast order, must match the export's
#    `ballot_chain_head` — and the registered voters: the count the
#    export carries must match the voter set).
ZK_VOTING=0x... ELECTION_ID=1 forge script script/ExportResults.s.sol --rpc-url <url>
python3 tools/voter_tool.py audit-results \
  --results exports/election-1-results.json \
  --ballots ballots.json --voters voters.json --election-id 1

# 6b. After finalizing, anchor the result on-chain and check the
#    anchor from the export (the audit's 10th check does this too):
#    ZKVOTING=0x... ELECTION_ID=1 forge script
#    script/AttestResults.s.sol --broadcast
python3 tools/voter_tool.py attestation-hash --results exports/election-1-results.json

# 6c. Bundle the election into one self-contained archive for the
#    record: the export, the ballots and the voter commitments only
#    (voter secrets and nullifier secrets are never copied in, so
#    the file is safe to publish). Anyone holding it re-verifies the
#    result from public data alone — manifest, tallies, voter root,
#    attestation, ballot chain, quorum, registered voters — with
#    `verify-archive` (exit 1 when any check fails). One check it
#    cannot do: whether every ballot came from a registered voter,
#    which needs the nullifier secrets — that stays with
#    `audit-results` and the authority's private voter set.
python3 tools/voter_tool.py archive \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --out election-1-archive.json
python3 tools/voter_tool.py verify-archive --archive election-1-archive.json
# -> valid: true, with the 13 per-check verdicts. A committed
#    example lives in tools/fixtures/election-archive.example.json.

# 6d. Publish the result as a Markdown report: the result table,
#    the winner (or the top-k ranking with --seats), turnout and
#    quorum, and the verification table — all recomputed from the
#    ballots, never copied from the export, so a tampered export
#    still shows the ballots' figures and a FAIL verdict (exit 1).
#    From an archive instead, --archive reads the self-contained
#    file and says plainly that the phantom-vote check could not
#    run from it. --out writes the file, otherwise it prints.
python3 tools/voter_tool.py report \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --out election-1-report.md
python3 tools/voter_tool.py report --archive election-1-archive.json
# -> # Election report: ... A committed example lives in
#    tools/fixtures/election-report.example.md.

# 6e. Compare two elections side by side as Markdown: the headline
#    table (title, mode, status, choices, ballots, turnout, quorum,
#    winner, margin, verification) and the per-choice tally table with
#    the B-A delta when both sides share the mode and choice list.
#    Each side takes the export triple or an archive (--archive-a /
#    --archive-b); --seats ranks the top-k on each side. Every figure
#    is recomputed from the ballots, never copied from the export —
#    a tampered export shows the ballots' figures and a FAIL verdict
#    (exit 1). A difference in winner or turnout is a finding, not an
#    error: the verdict is MATCH when both verify and the winner
#    matches, DIFFER when they verify but differ, FAIL when either
#    side fails verification. A cancelled election has no winner and
#    cannot verify as a finalized result, so it compares as FAIL.
python3 tools/voter_tool.py compare \
  --results-a exports/election-1-results.json \
  --ballots-a exports/election-1-ballots.json --voters-a voters.json \
  --election-id-a 1 --archive-b election-1-archive.json
# -> # Election comparison: ... A committed example lives in
#    tools/fixtures/election-compare.example.md.

# 6f. Walk the election ballot by ballot as a Markdown timeline: the
#    created event, every ballot in chain order with the running
#    tallies and the leader after it, and the closing event — with
#    the quorum and leader-change milestones underneath and the
#    verification table at the end. Every figure is recomputed from
#    the ballots, never copied from the export, so a tampered export
#    still shows the ballots' figures and a FAIL verdict (exit 1);
#    an invalid ballot (duplicate nullifier, out-of-range choice,
#    bad weight) is listed but never counted. From an archive
#    instead, --archive reads the self-contained file and says
#    plainly that the phantom-vote check could not run from it.
#    The timeline carries no wall-clock times: the export has none,
#    so the events are numbered in chain order and the output says so.
python3 tools/voter_tool.py timeline \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --out election-1-timeline.md
python3 tools/voter_tool.py timeline --archive election-1-archive.json
# -> # Election timeline: ... A committed example lives in
#    tools/fixtures/election-timeline.example.md.

# 6g. Digest several elections at once as Markdown: one row per
#    election (title, mode, status, ballots, turnout, quorum, winner,
#    verification), the totals by status underneath, and an
#    ALL VERIFIED / SOME FAILED verdict. Each election comes from an
#    archive: repeat --archive, or point --dir at a folder of archive
#    files (every *.json in it, sorted by name; the same file twice is
#    read once). Two archives of the same election are rejected, so
#    ballots can never be double-counted. Every figure is recomputed
#    from the ballots, never copied from the export, so a tampered
#    archive shows the ballots' figures and a SOME FAILED verdict
#    (exit 1); a difference between elections is a row in the table,
#    not an error. --seats ranks the top-k on each side. From an
#    archive the phantom-vote check could not run, and the digest says
#    so per election. --out writes the file, otherwise it prints.
python3 tools/voter_tool.py digest \
  --archive election-1-archive.json --archive election-2-archive.json \
  --out elections-digest.md
python3 tools/voter_tool.py digest --dir archives/
# -> # Election digest: ... A committed example lives in
#    tools/fixtures/election-digest.example.md.

# 6h. Verify one ballot receipt in full, as Markdown: whether the
#    receipt is in the published ballot list, whether the ballot was
#    actually counted (a duplicate nullifier or an invalid choice is
#    present but not counted), whether the election finalized, and
#    whether the nullifier belongs to a registered voter — with the
#    ballot's position and choice, and what the receipt proves (the
#    ballot is in the list and counted) and does not (it never names
#    the voter). The verdict is COUNTED, FOUND BUT NOT COUNTED, or
#    NOT FOUND (exit 1). --receipt takes the hex directly;
#    --receipt-file reads {"receipt": "0x..."} instead. From an
#    archive instead, --archive reads the self-contained file and
#    says plainly that the registered-voter check could not run from
#    it; a failed archive verification is warned about in the report
#    and fails the exit code. --out writes the file, otherwise it
#    prints. `check-receipt` stays the one-line presence check.
python3 tools/voter_tool.py verify-receipt \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --receipt 0x... --out election-1-receipt.md
python3 tools/voter_tool.py verify-receipt --archive election-1-archive.json \
  --receipt-file receipt.json
# -> # Ballot receipt verification: ... A committed example lives in
#    tools/fixtures/election-receipt.example.md.

# 6i. Export an election as CSV for auditors: ballots.csv (one row
#    per ballot — index, nullifier, choice, choice label, weight,
#    vote data, receipt) and results.csv (one row per choice with
#    the recomputed tallies and shares, plus a TOTAL row), with a
#    summary.json alongside (election, mode, status, ballot and
#    choice counts, the verification verdict and the failing checks,
#    the file list). The tallies are recomputed from the ballots,
#    never copied from the export, so a tampered export still shows
#    the ballots' figures; the files are written even when
#    verification fails, and the command exits 1 — a failed export
#    is never mistaken for a clean one. From an archive instead,
#    --archive reads the self-contained file and the summary says
#    plainly that the phantom-vote check could not run from it. A
#    ballot whose vote data cannot be derived (a ranking that is not
#    a permutation, a weighted ballot without a weight) is still
#    exported with its vote-data and receipt cells left blank.
#    Committed examples live in
#    tools/fixtures/election-1-ballots.example.csv and
#    tools/fixtures/election-1-results.example.csv.
python3 tools/voter_tool.py export-csv \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --out-dir election-1-csv
python3 tools/voter_tool.py export-csv --archive election-1-archive.json \
  --out-dir election-1-csv
# -> {"out_dir": "election-1-csv", "election_id": 1, ... "valid": true}

# 6j. Verify a whole batch of ballot receipts at once, as Markdown:
#    one row per receipt (COUNTED, FOUND BUT NOT COUNTED, or NOT
#    FOUND, with the ballot's position and choice when found), the
#    per-verdict counts, and any receipt submitted twice in the
#    batch — the same receipt claimed by two entries, which one
#    nullifier cannot honestly produce. The verdict is ALL COUNTED
#    only when every receipt is COUNTED and the batch holds no
#    duplicates, otherwise SOME FAILED (exit 1). --receipt is
#    repeatable; --receipts reads a file holding {"receipts":
#    ["0x...", ...]} or a bare list ["0x...", ...]. From an archive
#    instead, --archive reads the self-contained file and says
#    plainly that the registered-voter check could not run from it;
#    a failed archive verification is warned about in the report
#    and fails the exit code. --out writes the file, otherwise it
#    prints. `verify-receipt` stays the single-receipt check.
python3 tools/voter_tool.py verify-receipts \
  --results exports/election-1-results.json \
  --ballots exports/election-1-ballots.json --voters voters.json \
  --election-id 1 --receipt 0x... --receipt 0x... --out election-1-receipts.md
python3 tools/voter_tool.py verify-receipts --archive election-1-archive.json \
  --receipts receipts.json
# -> # Batch ballot receipt verification: ... A committed example lives in
#    tools/fixtures/election-receipts.example.md.

# 7. Dry-run a whole election off-chain first (no chain needed):
#    10 voters, 3 choices, 80% turnout, reproducible with --seed 7.
#    Writes the voter set and the ballots, prints the tally and the
#    audit verdict; exits 1 if the audit fails. --quorum N dry-runs
#    the minimum-turnout bar: the audit fails (exit 1) when the
#    simulated turnout falls short, mirroring on-chain finalize.
python3 tools/voter_tool.py simulate-election --voters 10 --choices 3 --seed 7 \
  --turnout 0.8 --quorum 8 --voters-out sim-voters.json --ballots-out sim-ballots.json

# 8. For an approval election, add --mode approval to the audit and
#    simulation commands: each ballot's `choice` is then a bitmask
#    (bit i set = choice i approved), the tallies count one approval
#    per set bit, and `total_votes` counts ballots, not approvals.
python3 tools/voter_tool.py simulate-election --voters 10 --choices 3 --seed 7 \
  --turnout 0.8 --mode approval --voters-out sim-voters.json --ballots-out sim-ballots.json
python3 tools/voter_tool.py audit --ballots sim-ballots.json --choices 3 --mode approval

# 9. For a ranked election, add --mode ranked instead: each ballot's
#    `choice` is the ranking list (most preferred first), the tallies
#    are Borda scores, and `total_votes` counts ballots, not points.
#    A ranked ballot's receipt uses the packed ranking — get it with
#    `pack-ranking --ranking 2,0,1` (prints 258) — and `check-receipt`
#    takes --mode ranked. The instant-runoff winner is the second
#    opinion on the same ballots: `irv --ballots sim-ballots.json
#    --choices 3` prints the winner, the rounds run, and the
#    per-round first-preference counts (a ballot's `choice` may also
#    be the packed uint256 `BallotCast` carries). `simulate-election
#    --mode ranked` prints the IRV winner next to the Borda one.
python3 tools/voter_tool.py simulate-election --voters 10 --choices 3 --seed 7 \
  --turnout 0.8 --mode ranked --voters-out sim-voters.json --ballots-out sim-ballots.json
python3 tools/voter_tool.py audit --ballots sim-ballots.json --choices 3 --mode ranked
python3 tools/voter_tool.py irv --ballots sim-ballots.json --choices 3

# 10. For a weighted election, generate the voter set with weights
#     first (--random-weights draws seeded weights 1-5, or pass
#     --weights 3,2,1), then add --mode weighted: the root is built
#     over the weighted leaves, each ballot carries its voter's
#     weight, the tallies are weighted sums, and `total_votes`
#     counts ballots, not weight. A weighted ballot's receipt uses
#     the bound (choice, weight) value — `check-receipt` takes
#     --mode weighted.
python3 tools/voter_tool.py gen-identities --count 10 --seed 7 --random-weights --out sim-voters.json
python3 tools/voter_tool.py simulate-election --voters 10 --choices 3 --seed 7 \
  --turnout 0.8 --mode weighted --voters-out sim-voters.json --ballots-out sim-ballots.json
python3 tools/voter_tool.py audit --ballots sim-ballots.json --choices 3 --mode weighted
```

## Commands

| Command | What it does |
| --- | --- |
| `gen-identities --count N [--seed S] --out FILE` | Generate N voter identities and save them as JSON. |
| `commitment --secret X --nullifier-secret Y` | `keccak256(abi.encode(secret, nullifierSecret))`. |
| `nullifier --nullifier-secret X --election-id N` | `keccak256(abi.encode(nullifierSecret, electionId))`. |
| `root --voters FILE` | Merkle root of the file's commitments, in order. |
| `proof --voters FILE --index I` | Membership proof for voter `I` (JSON: leaf + proof). |
| `verify --root R --leaf L --proof P1,P2,...` | Check a proof; exits 1 when invalid. |
| `audit --ballots FILE --choices N [--mode MODE]` | Recompute a tally; flags duplicate nullifiers and out-of-range choices; exits 1 when invalid. In approval mode (`--mode approval`) each ballot's `choice` is a bitmask and the tallies count one approval per set bit. In ranked mode (`--mode ranked`) each ballot's `choice` is a ranking list and the tallies are Borda scores. In weighted mode (`--mode weighted`) each ballot carries a `weight` and the tallies are weighted sums. |
| `gen-identities --count N [--seed S] [--weights W1,W2,... \| --random-weights] --out FILE` | Generate a voter set; with `--random-weights` (seeded 1-5) or an explicit `--weights` list each voter also carries a `weight` for weighted elections. |
| `weighted-leaf --commitment 0x... --weight W` | The weighted leaf for a commitment + weight: `keccak256(abi.encode(commitment, weight))` — the leaf a weighted election's root is built from. |
| `bind-choice-delegate --choice C --delegate-commitment 0x...` | The bound (choice, delegate) field element a delegated ballot proves: `keccak256(abi.encode(choice, delegateCommitment))` reduced modulo the alt_bn128 scalar field — mirrors `ZkVoting._bindChoiceDelegate`. |
| `audit-results --results FILE --ballots FILE --voters FILE --election-id N [--mode MODE]` | Audit an exported on-chain result against its ballots and voter set (12 checks: tallies, total, winner, finalized, duplicates, choice range, voter root, ballots from registered voters, quorum, attestation, ballot chain, registered voters); exits 1 on any failure. The export's own `mode` field governs the audit when present; `--mode` is only a fallback for older exports. The attestation check runs only when the export carries a non-zero attestation; the ballot-chain check runs only when it carries a non-zero `ballot_chain_head`; the registered-voter check runs only when it carries a `registered_voters` count. |
| `stats --results FILE --ballots FILE --voters FILE --election-id N [--mode MODE]` | Turnout and race stats for an exported election, recomputed from its ballots: ballots cast, registered voters, turnout in basis points and percent, per-choice votes and shares of the tally total, leader and margin, quorum status. The registered count is the export's declaration when present, else the voter set's size. |
| `top-winners --results FILE --ballots FILE --voters FILE --election-id N --seats K [--mode MODE]` | The top-k choices of an exported election in rank order, recomputed from its ballots (never trusting the export's tallies): winners with names and votes, the cutoff tally, and the gap over the best non-winner (null when k covers every choice). Ties go to the earliest-listed choice, like `ZkVoting.topWinners`. |
| `attestation-hash --results FILE [--mode MODE]` | Compute the attestation hash of an exported result (`keccak256(abi.encode(electionId, mode, voterRoot, tallies, totalVotes, winningChoice, quorum))`) — the hash `ZkVoting.attestationOf` stores. Compare it with the on-chain anchor before trusting an export. |
| `ballot-chain --ballots FILE --election-id N [--mode MODE]` | Recompute an election's ballot-chain head from its ballots, in cast order (`keccak256(prevHead, nullifier, voteData)` from the genesis) — the head `ZkVoting.ballotChainHeadOf` stores. Compare it with the on-chain head (or the export's `ballot_chain_head`) before trusting a ballot list: a dropped, reordered or altered ballot recomputes to a different head. |
| `receipt --nullifier-secret X --election-id N --choice C` | Your ballot receipt: `keccak256(abi.encode(nullifier, choice, electionId))`. For an approval ballot, `--choice` is the bitmask; for a ranked ballot, the packed ranking (see `pack-ranking`); for a weighted ballot, the bound (choice, weight) value — use `check-receipt --mode weighted` instead of computing it by hand. |
| `pack-ranking --ranking R1,R2,...` | Pack a ranking (most preferred first) into the uint256 a ranked ballot carries in its proof and `BallotCast` event, e.g. `2,0,1` → `258`. |
| `irv --ballots FILE --choices N` | Instant-runoff winner for a ranked election, recomputed from its ballots (ranking lists, or the packed uint256 `BallotCast` carries); prints the winner, the rounds run, and the per-round first-preference counts. The Borda winner stays the finalized result — IRV is the second opinion. |
| `check-receipt --receipt R --ballots FILE --election-id N [--mode MODE]` | Check whether receipt `R` appears in the published ballot list; prints `counted` or `NOT FOUND`, exits 1 when absent. Pass `--mode ranked` for a ranked ballot list (receipts there use the packed ranking) or `--mode weighted` for a weighted one (receipts there use the bound (choice, weight) value). |
| `verify-receipt --results FILE --ballots FILE --voters FILE --election-id N --receipt R [--mode MODE] [--out FILE]` | Verify one ballot receipt in full as Markdown: found in the published list, actually counted, election finalized, nullifier from a registered voter — with the ballot's position and choice, and what the receipt proves and does not. The verdict is COUNTED, FOUND BUT NOT COUNTED, or NOT FOUND; exits 1 when any check fails. `--receipt-file FILE` reads `{"receipt": "0x..."}` instead of `--receipt`; `--archive FILE` verifies from a self-contained archive instead of the export triple (the registered-voter check is skipped with a note, and a failed archive verification is warned about and fails the exit code). |
| `verify-receipts --results FILE --ballots FILE --voters FILE --election-id N --receipt R [--receipt R ...] [--mode MODE] [--out FILE]` | Verify a batch of ballot receipts at once as Markdown: one row per receipt (COUNTED, FOUND BUT NOT COUNTED, or NOT FOUND, with the ballot's position and choice when found), the per-verdict counts, and any receipt submitted twice in the batch. The verdict is ALL COUNTED only when every receipt is COUNTED and the batch holds no duplicates, otherwise SOME FAILED; exits 1 when any receipt fails or is duplicated. `--receipts FILE` reads `{"receipts": ["0x...", ...]}` or a bare list instead of repeatable `--receipt`; `--archive FILE` verifies from a self-contained archive instead of the export triple (the registered-voter check is skipped with a note, and a failed archive verification is warned about and fails the exit code). |
| `export-csv --results FILE --ballots FILE --voters FILE --election-id N [--mode MODE] --out-dir DIR` | Export an election as CSV for auditors: `ballots.csv` (one row per ballot — index, nullifier, choice, choice label, weight, vote data, receipt) and `results.csv` (one row per choice with the recomputed tallies and shares, plus a TOTAL row), with a `summary.json` alongside (election, mode, status, counts, the verification verdict and failing checks). The tallies are recomputed from the ballots, never copied from the export; the files are written even when verification fails, and the command exits 1. `--archive FILE` exports from a self-contained archive instead of the export triple (the summary says the phantom-vote check could not run). |
| `simulate-election --voters N --choices C [--seed S] [--election-id E] [--turnout F] [--quorum Q] [--mode MODE] --voters-out FILE --ballots-out FILE` | Dry-run a whole election: generates the voter set, builds the root, casts shuffled ballots at `turnout` (default 1.0), writes both files, prints the tally, the ballot-chain head and the audit verdict (10 checks when `--quorum` is set); exits 1 if the audit fails. In approval mode (`--mode approval`) each ballot approves a random non-empty subset of the choices, carried as a bitmask. In ranked mode (`--mode ranked`) each ballot ranks every choice in a random order, carried as a ranking list, and the summary also prints the instant-runoff winner next to the Borda one. In weighted mode (`--mode weighted`) each voter gets a seeded weight 1-5, the root is built over the weighted leaves, and each ballot carries its voter's weight. |

## Voter-set file format

```json
{"count": 5, "voters": [{"secret": "0x...", "nullifier_secret": "0x...", "commitment": "0x..."}]}
```

**The file holds live voting secrets.** Anyone holding it can vote as
any of these identities, so it is the authority's working file — never
publish it, never commit it with real secrets. The fixtures in
`tools/fixtures/` use a fixed seed and exist only for tests and demos.

## How it stays in sync with the contracts

* `tools/test_voter_tool.py` pins the Python code to on-chain
  known-answer vectors (the fixed secrets from `test/ZkVoting.t.sol`).
* `test/OffchainTooling.t.sol` reads the tool-generated fixtures and
  verifies commitments, root and proofs with the on-chain libraries.
* `script/ExportRoot.s.sol` recomputes any voter set's root on-chain.

If the tool and the contracts ever drift, one of those three goes red.
