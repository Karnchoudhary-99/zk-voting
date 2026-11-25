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
