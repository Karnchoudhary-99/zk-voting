# Self-review checklist — 2026-11-24

Run on a fresh clone (`/tmp/zk-voting-review`) of `main` at PR #18,
before the public flip. The flip itself waits for the pace window
(earliest ~2026-11-28); this checklist only verifies the repo is
ready for it.

## Results

| Check | Result |
|---|---|
| Fresh clone builds (`forge build`) | ✅ clean (only pre-existing `block.timestamp` lints — voting windows are by design) |
| Foundry suite (`forge test`) | ✅ 164 passed, 0 failed (12 suites, incl. 13 fuzz invariants, 256 runs × depth 100, 0 reverts) |
| Python suite (`pytest tools/test_voter_tool.py`) | ✅ 56 passed |
| Demo (`forge script script/Demo.s.sol`) | ✅ runs end-to-end: single, approval, ranked (Borda) and weighted elections finalize with the expected winners |
| Export audit (`audit-results` on `exports/election-1-*.json`) | ✅ valid, all checks pass |
| README test counts (164 Foundry + 56 pytest) | ✅ match the suite |
| Gas report vs `forge build --sizes` | ✅ matches (ZkVoting 10,874 B runtime, deploy 4,095,033 gas) |
| EIP-170 size limit (24,576 B runtime) | ✅ all contracts under it (largest: ZkVoting 10,874 B) |
| LICENSE | ✅ MIT, present |
| `.gitignore` | ✅ sane (`out/`, `cache/`, `__pycache__/`, `exports/`, `*.log`) |
| TODO / FIXME stubs | ✅ none |
| Secrets / keys / tokens in the tree | ✅ none (only design-doc mentions of voter secrets, which never leave the voter's machine) |
| Tracked binaries | ✅ none (45 tracked files, all source/docs) |
| Honest limitations documented | ✅ placeholder trusted-setup key, keccak256 instead of Poseidon, no circuit yet (README + gas report) |

## Findings fixed in this review

1. **Formatting never enforced** — 8 files failed `forge fmt --check`
   (`src/IVerifier.sol`, `src/Groth16Verifier.sol`, `script/Demo.s.sol`,
   `script/ExportRoot.s.sol`, `test/ZkVotingHandler.sol`,
   `test/ZkVotingInvariants.t.sol`, `test/WeightedVoting.t.sol`,
   `test/OffchainTooling.t.sol`). Fixed with `forge fmt` (whitespace
   only, no logic changes).
2. **CI had no format gate** — added `forge fmt --check` to
   `.github/workflows/ci.yml` so formatting cannot drift again.

## Remaining before the flip

- Nothing code-side. Flip to public on/after ~2026-11-28 (pace rule),
  then add topics (`solidity`, `zero-knowledge`, `voting`,
  `foundry`, `groth16`, `web3`).
