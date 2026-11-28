# Self-review checklist — 2026-11-28 (final, at the public flip)

Final re-run at `main` at PR #56 (merge commit `7bebf3b`). The
2026-11-27 re-run 4 predates only the docs-only PR #56 commit, so
this re-run re-verifies the whole checklist on a genuine fresh
clone (`/tmp/zk-voting-flip-review`, submodule initialized) at the
exact commit being flipped. Nothing in the clone was edited during
the review. One environment note: the VM's system python3 has no
pytest installed, so the Python suite ran in a disposable
`/tmp/zk-review-venv` (pytest 9.2.0) — a machine setup gap, not a
repo problem. `exports/` is gitignored, so the clone had no export
files until `forge test` ran — `test/ExportResults.t.sol` writes
`exports/election-1-*.json` itself, and every tool check below ran
against that generated export, i.e. the repo's own export audited
by the repo's own tools, with `--voters
tools/fixtures/voter-set.json` (the 5-voter set the export test
uses).

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 308 passed, 0 failed (23 suites, incl. 29 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 229 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: all twenty walkthroughs complete, 13 elections finalize with the expected winners (council 2), 0 failed finalizations |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 12 checks pass |
| Archive (`archive` + `verify-archive` on the same export) | ✅ valid, all 13 checks pass |
| Election report (`report` on the same export, `--archive` on the archive) | ✅ valid: export report 12/12 PASS, archive report 13/13 PASS with the phantom-check note |
| Election comparison (`compare` export vs archive of the same election) | ✅ MATCH, both sides verify |
| Election timeline (`timeline` on the same export, `--archive` on the archive) | ✅ valid: export timeline 12/12 PASS, archive timeline 13/13 PASS with the phantom-check note |
| Election digest (`digest` on the export archive + the archive fixture) | ✅ valid: 2 elections, 7 ballots, ALL VERIFIED, both rows PASS 13/13 with the phantom-check note |
| Ballot receipt verification (`verify-receipt` on the same export) | ✅ valid: COUNTED, ballot #2 of 3, all checks pass |
| Batch receipt verification (`verify-receipts` on the same export) | ✅ valid: ALL COUNTED — 3 of 3 receipts |
| CSV export (`export-csv` on the same export) | ✅ valid: ballots.csv, results.csv and summary.json written |
| README test counts (308 Foundry + 229 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 22,428 B runtime, deploy 6,412,550 gas; 2,148 B EIP-170 margin) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 22,428 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none in tracked source (only git hook sample files under `.git/hooks/`, not part of the repo) |
| Secrets / keys / tokens in the tree | ✅ none (only `--private-key` CLI-flag mentions in scripts/docs; hex values found are public test vectors: attestation hash, chain head, fixture commitments; `secret` hits are design-doc mentions of voter secrets, which never leave the voter's machine) |
| Tracked binaries | ✅ none (72 tracked files, all source/docs/fixtures; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet, archive cannot re-check phantom votes, report/timeline/digest recompute from ballots, timeline has no wall-clock times, digest rejects duplicate election ids (README + gas report + tooling docs) |

## Findings

None. One note carried to the flip: GitHub Actions is
billing-blocked at the account level (PR #56 CI also failed in 2 s
with zero steps executed), so CI has not run on `main` since PR #40.
The merges since then were verified locally per the #36 precedent.
Karn needs to fix the billing/spending limit on return and re-run
CI on `main` after the flip.

## Previous review (2026-11-27, PR #55)

- Re-run 4 at PR #55, fresh clone, no findings; this final re-run
  covers only the docs-only PR #56 commit on top of it.

# Self-review checklist — 2026-11-27 (re-run 4)

Re-run at `main` at PR #55 (batch receipt verification). The 2026-11-27
re-run 3 predates PRs #53–#55 — ballot receipt verification, CSV
export for auditors, and batch receipt verification — so the checklist
was re-run in full before the public flip. The flip itself waits for
the pace window (earliest ~2026-11-28); this checklist only verifies
the repo is ready for it.

**Fresh-clone step:** this re-run verified a genuine fresh clone
(`/tmp/zk-voting-review6`, at merge commit `6f98603`, submodule
initialized) instead of the main work tree. Nothing in the clone was
edited during the review. One mechanics note: `exports/` is
gitignored, so the clone has no export files until `forge test` runs
— `test/ExportResults.t.sol` writes `exports/election-1-*.json`
itself, and every tool check below ran against that generated
export, i.e. the repo's own export audited by the repo's own tools.

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 308 passed, 0 failed (23 suites, incl. 29 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 229 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: all twenty walkthroughs complete, 13 elections finalize with the expected winners (council 2), 0 failed finalizations |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 12 checks pass |
| Archive (`archive` + `verify-archive` on the same export) | ✅ valid, all 13 checks pass |
| Election report (`report` on the same export, `--archive` on the fixture) | ✅ valid: export report 12/12 PASS, archive report 13/13 PASS with the phantom-check note |
| Election comparison (`compare` export vs archive of the same election) | ✅ MATCH, both sides verify |
| Election timeline (`timeline` on the same export, `--archive` on the archive) | ✅ valid: export timeline 12/12 PASS, archive timeline 13/13 PASS with the phantom-check note |
| Election digest (`digest` on the export archive + the archive fixture) | ✅ valid: 2 elections, 7 ballots, ALL VERIFIED, both rows PASS 13/13 with the phantom-check note |
| Ballot receipt verification (`verify-receipt` on the same export) | ✅ valid: COUNTED, ballot #2 of 3, all checks pass |
| Batch receipt verification (`verify-receipts` on the same export) | ✅ valid: ALL COUNTED — 3 of 3 receipts |
| CSV export (`export-csv` on the same export) | ✅ valid: ballots.csv, results.csv and summary.json written |
| README test counts (308 Foundry + 229 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 22,428 B runtime, deploy 6,412,550 gas; 2,148 B EIP-170 margin) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 22,428 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none (the only hit is this checklist's own row text) |
| Secrets / keys / tokens in the tree | ✅ none (hex values found are public test vectors: attestation hash, chain head, fixture commitments; `secret` hits are design-doc mentions of voter secrets, which never leave the voter's machine) |
| Tracked binaries | ✅ none (72 tracked files, all source/docs/fixtures; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet, archive cannot re-check phantom votes, report/timeline/digest recompute from ballots, timeline has no wall-clock times, digest rejects duplicate election ids (README + gas report + tooling docs) |

## Findings

None code-side. One note for the flip: GitHub Actions is
billing-blocked at the account level (PR #55 CI also failed in 2 s
with zero steps executed), so CI has not run on `main` since PR #40.
The merges since then were verified locally per the #36 precedent.
Karn needs to fix the billing/spending limit on return and re-run
CI on `main` after the flip.

## Previous review (2026-11-27, PR #51)

- Re-run 3 predates PRs #53–#55 — ballot receipt verification, CSV
  export for auditors, and batch receipt verification; this re-run
  covers all three on top of it.

# Self-review checklist — 2026-11-27 (re-run 3)

Re-run at `main` at PR #51 (election digest). The 2026-11-27 re-run 2
predates PR #51 — the election digest — so the checklist was re-run
in full before the public flip. The flip itself waits for the pace
window (earliest ~2026-11-28); this checklist only verifies the repo
is ready for it.

**Fresh-clone step, resolved:** the deviation from re-run 2 is closed
— this re-run verified a genuine fresh clone
(`/tmp/zk-voting-review5`, at merge commit `1594841`, submodule
initialized) instead of the main work tree. Nothing in the clone was
edited during the review.

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 308 passed, 0 failed (23 suites, incl. 29 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 166 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: all twenty walkthroughs complete, 13 elections finalize with the expected winners (council 2), 0 failed finalizations |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 12 checks pass |
| Archive (`archive` + `verify-archive` on the same export) | ✅ valid, all 13 checks pass |
| Election report (`report` on the same export, `--archive` on the fixture) | ✅ valid: export report 12/12 PASS, archive report 13/13 PASS with the phantom-check note |
| Election comparison (`compare` export vs archive of the same election) | ✅ MATCH, both sides verify |
| Election timeline (`timeline` on the same export, `--archive` on the archive) | ✅ valid: export timeline 12/12 PASS, archive timeline 13/13 PASS with the phantom-check note |
| Election digest (`digest` on the export archive + the archive fixture) | ✅ valid: 2 elections, 7 ballots, ALL VERIFIED, both rows PASS 13/13 with the phantom-check note |
| README test counts (308 Foundry + 166 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 22,428 B runtime, deploy 6,412,550 gas; 2,148 B EIP-170 margin) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 22,428 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none (the only hit is this checklist's own row text) |
| Secrets / keys / tokens in the tree | ✅ none (hex values found are public test vectors: attestation hash, chain head, fixture commitments; `secret` hits are design-doc mentions of voter secrets, which never leave the voter's machine) |
| Tracked binaries | ✅ none (68 tracked files, all source/docs/fixtures; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet, archive cannot re-check phantom votes, report/timeline/digest recompute from ballots, timeline has no wall-clock times, digest rejects duplicate election ids (README + gas report + tooling docs) |

## Findings

None code-side. One note for the flip: GitHub Actions is
billing-blocked at the account level (PR #51 CI also failed in 2 s
with zero steps executed), so CI has not run on `main` since PR #40.
The merges since then were verified locally per the #36 precedent.
Karn needs to fix the billing/spending limit on return and re-run
CI on `main` after the flip.

## Previous review (2026-11-27, PR #49)

- Fresh-clone step blocked by an execution-risk check — verified on
  the main work tree at the same commit instead; retried and resolved
  in this re-run (fresh clone at PR #51).
- The election digest (PR #51) is the only change since; this re-run
  covers it.

# Self-review checklist — 2026-11-27 (re-run 2)

Re-run at `main` at PR #49 (election timeline). The 2026-11-27 review
predates PRs #48–#49 — election comparison and the election timeline
— so the checklist was re-run in full before the public flip. The
flip itself waits for the pace window (earliest ~2026-11-28); this
checklist only verifies the repo is ready for it.

**Deviation from the usual fresh-clone step, recorded honestly:** the
fresh clone to `/tmp/zk-voting-review5` was blocked by an
execution-risk check on the cloned content, so the clone was removed
unbuilt and this re-run verified the main work tree at the same commit
(`693689b`, PR #49 merge) instead. The tree was clean at that commit
and nothing in it was edited during the review — the numbers below
are the work tree's, not a separate clone's. The next session should
retry the fresh-clone step; if it stays blocked, that is a tooling
limitation to flag to Karn, not a repo problem.

## Results

| Check | Result |
|---|---|
| Work tree builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 308 passed, 0 failed (23 suites, incl. 29 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 154 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: all twenty walkthroughs finalize with the expected winners (council 2) |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 12 checks pass |
| Archive (`archive` + `verify-archive` on the same export) | ✅ valid, all 13 checks pass |
| Election report (`report` on the same export, `--archive` on the fixture) | ✅ valid: export report 12/12 PASS, archive report 13/13 PASS with the phantom-check note |
| Election comparison (`compare` export vs archive) | ✅ MATCH, both sides verify |
| Election timeline (`timeline` on the same export, `--archive` on the archive) | ✅ valid: export timeline 12/12 PASS, archive timeline 13/13 PASS with the phantom-check note |
| README test counts (308 Foundry + 154 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 22,428 B runtime, deploy 6,412,550 gas; 2,148 B EIP-170 margin) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 22,428 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none (the only hit is this checklist's own row text) |
| Secrets / keys / tokens in the tree | ✅ none (hex values found are public test vectors: attestation hash, chain head, fixture commitments; `secret` hits are design-doc mentions of voter secrets, which never leave the voter's machine) |
| Tracked binaries | ✅ none (67 tracked files, all source/docs; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet, archive cannot re-check phantom votes, report/timeline recompute from ballots, timeline has no wall-clock times (README + gas report + tooling docs) |

## Findings

None code-side. Two notes for the flip: (1) GitHub Actions is
billing-blocked at the account level (PR #49 CI also failed in 2 s
with zero steps executed), so CI has not run on `main` since PR #40.
The merges since then were verified locally per the #36 precedent.
Karn needs to fix the billing/spending limit on return and re-run
CI on `main` after the flip. (2) The fresh-clone step of this
re-run was blocked by an execution-risk check (see the deviation
note above) — retry it in a later session.

## Previous review (2026-11-27, PR #46)

- Fresh-clone verification at 308 Foundry + 123 pytest green.
- The election comparison (PR #48) and election timeline (PR #49)
  are the only changes since; this re-run covers both.

# Self-review checklist — 2026-11-27 (re-run)

Re-run on a fresh clone (`/tmp/zk-voting-review4`) of `main` at PR #46.
The 2026-11-26 review predates PR #46 — the election report — so the
checklist was re-run in full before the public flip. The flip itself
waits for the pace window (earliest ~2026-11-28); this checklist only
verifies the repo is ready for it.

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 308 passed, 0 failed (23 suites, incl. 29 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 123 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: all twenty walkthroughs finalize with the expected winners (council 2) |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 12 checks pass |
| Archive (`archive` + `verify-archive` on the same export) | ✅ valid, all 13 checks pass |
| Election report (`report` on the same export, `--archive` on the fixture) | ✅ valid: export report 12/12 PASS, archive report 13/13 PASS with the phantom-check note |
| README test counts (308 Foundry + 123 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 22,428 B runtime, deploy 6,412,550 gas; 2,148 B EIP-170 margin) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 22,428 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none (the only hit is this checklist's own row text) |
| Secrets / keys / tokens in the tree | ✅ none (hex values found are public test vectors: attestation hash, chain head, fixture commitments) |
| Tracked binaries | ✅ none (65 tracked files, all source/docs; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet, archive cannot re-check phantom votes, report recomputes from ballots (README + gas report + tooling docs) |

## Findings

None. Note for the flip: GitHub Actions is billing-blocked at the
account level (PR #46 CI also failed in 2 s with zero steps executed),
so CI has not run on `main` since PR #40. The merges since then were
verified locally per the #36 precedent. Karn needs to fix the
billing/spending limit on return and re-run CI on `main` after the flip.

## Previous review (2026-11-26, PR #44)

- Fresh-clone verification at 308 Foundry + 111 pytest green.
- The election report (PR #46) is the only change since; this re-run covers it.

# Self-review checklist — 2026-11-26 (re-run)

Re-run on a fresh clone (`/tmp/zk-voting-review3`) of `main` at PR #44.
The 2026-11-25 review predates PRs #31–#44 — turnout stats, vote
delegation, multi-winner top-k and the election archive — so the
checklist was re-run in full before the public flip. The flip itself
waits for the pace window (earliest ~2026-11-28); this checklist only
verifies the repo is ready for it.

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 308 passed, 0 failed (23 suites, incl. 29 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 111 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: all twenty walkthroughs finalize with the expected winners (council 2) |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 12 checks pass |
| Archive (`archive` + `verify-archive` on the same export) | ✅ valid, all 13 checks pass |
| README test counts (308 Foundry + 111 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 22,428 B runtime, deploy 6,412,550 gas; 2,148 B EIP-170 margin) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 22,428 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none (one hit is the checklist's own row text) |
| Secrets / keys / tokens in the tree | ✅ none (hex values found are public test vectors: attestation hash, chain head, fixture commitments) |
| Tracked binaries | ✅ none (64 tracked files, all source/docs; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet, archive cannot re-check phantom votes (README + gas report + tooling docs) |

## Findings

None. Note for the flip: GitHub Actions is billing-blocked at the
account level (PR #41 and PR #44 CI jobs failed in 1–2 s with zero
steps executed), so CI has not run on `main` since PR #40. The
merges since then were verified locally per the #36 precedent.
Karn needs to fix the billing/spending limit on return and re-run
CI on `main` after the flip.

## Previous review (2026-11-25, PR #30)

- Fresh-clone verification at 218 Foundry + 79 pytest green.
- Found and fixed: PR #29 was merged on red CI (`forge fmt --check`
  failed on `script/Demo.s.sol`) — fixed by PR #30; lesson: read the
  check result *before* merging.

# Self-review checklist — 2026-11-25 (re-run)

Re-run on a fresh clone (`/tmp/zk-voting-review2`) of `main` at PR #30.
The first review (2026-11-24, PR #19) predates PRs #20–#30 — voter-root
fix, instant runoff, results attestation, ballot chain, emergency
pause and the fmt fix — so the checklist was re-run in full before
the public flip. The flip itself waits for the pace window (earliest
~2026-11-28); this checklist only verifies the repo is ready for it.

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| `forge fmt --check` | ✅ clean |
| Foundry suite (`forge test`) | ✅ 218 passed, 0 failed (17 suites, incl. 18 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 79 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: single, approval, ranked (Borda + IRV disagreement), weighted, root-fix, attestation, ballot-chain and pause elections finalize with the expected winners |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all 11 checks pass |
| README test counts (218 Foundry + 79 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 14,696 B runtime, deploy 4,861,558 gas) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 14,696 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none |
| Secrets / keys / tokens in the tree | ✅ none (only design-doc mentions of voter secrets, which never leave the voter's machine) |
| Tracked binaries | ✅ none (53 tracked files, all source/docs; `lib/forge-std` is a submodule) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet (README + gas report) |

## Findings fixed in this review

1. **PR #29 was merged on red CI** — the `forge fmt --check` step
   failed on `script/Demo.s.sol` (pause-step results tuple split
   over two lines; the one-liner fits), and the merge ran before
   the CI result was read. Fixed by PR #30 (one-line tuple, fmt
   clean, main CI green again). Lesson for future sessions: read
   the check result *before* merging — `gh pr checks --watch`
   exits 0 even when a check fails, so a chained merge must wait
   for an explicit pass.

## Previous review (2026-11-24, PR #19)

- Fresh-clone verification at 164 Foundry + 56 pytest green.
- Found and fixed: formatting never enforced (8 files failed
  `forge fmt --check` — fixed with `forge fmt`), CI had no format
  gate (added `forge fmt --check` to `.github/workflows/ci.yml`).

## Remaining before the flip

- Nothing code-side. Flip to public on/after ~2026-11-28 (pace rule),
  then add topics (`solidity`, `zero-knowledge`, `voting`,
  `foundry`, `groth16`, `web3`).
- After the flip, re-run CI on `main` once the account billing block
  is fixed (see Findings above).
