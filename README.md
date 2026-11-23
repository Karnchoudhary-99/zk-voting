# ZK Voting

Private on-chain voting with zero-knowledge proofs — cast a ballot
without revealing who you are, and prove the tally without trusting
a counter.

> **Status:** in progress (project #40 of the portfolio program).

## Roadmap

- [x] Project scaffold (README roadmap, license, gitignore, CI)
- [x] Ballot commitments (voter registration, commitment scheme, nullifiers)
- [x] ZK proof verification (Groth16-style verifier interface, proof checks)
- [x] Election lifecycle (create, open, close, tally)
- [x] Double-vote protection (nullifier registry, replay rejection)
- [x] Tally + results (verifiable counts, public results)
- [x] Invariant fuzz tests + gas report
- [ ] Self-review checklist, then public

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
  against the public inputs `[voterRoot, nullifier, electionId, choice]`.
  The circuit proves membership in the voter root, correct nullifier
  derivation, and the stated choice — without revealing the voter.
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

## Election lifecycle (done)

- `ZkVoting` — the authority creates elections with a snapshotted voter
  root (`createElection`, 2–16 choices, registration/voting windows);
  anyone casts a ballot during the window (`castVote`: proof check,
  then nullifier spend — a double vote reverts); the authority
  finalizes after the window (`finalize`, one-way), and anyone reads
  the tally (`results`, `getElection`). Ties go to the earliest-listed
  choice. `setVerifier` swaps the proof verifier.
- `Merkle` — root computation and membership proofs over the registered
  commitments (sorted-pair hashing, so proofs never state left/right).
  The root is built from commitments in registration order; the
  authority computes it off-chain and passes it to `createElection`.

## Invariant fuzz tests + gas report (done)

- `test/ZkVotingHandler.sol` + `test/ZkVotingInvariants.t.sol` —
  stateful fuzz over the whole system (registry, nullifiers,
  elections, ballots): 7 invariants, 256 runs x depth 100,
  25,600 handler calls per invariant, 0 reverts. The handler only
  issues guarded calls (`fail_on_revert = true`). Invariants pin
  down: tallies sum to totalVotes and match the spent-nullifier
  count, finalized tallies never change, the winner is the first
  max tally, the registry enumerates exactly the ghost set in
  order, every voter root equals its creation snapshot, and
  nullifiers stay scoped per election.
- `docs/gas-report.md` — contract sizes (all under the EIP-170
  24,576-byte limit; `ZkVoting` is 4,850 bytes runtime), full-system
  deployment at 2,887,152 gas, and happy-path call costs. Ballot gas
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

Run the end-to-end voting demo — registers 3 sample voters, creates an
election, casts two ballots, shows the double-vote rejection, then
finalizes and prints the tally:

```bash
forge script script/Demo.s.sol
# registered voters:      3
# election created:       1
# ballots in election 1:  1
# double vote rejected:  nullifier already spent
# ballots in election 1:  2
# final tally Red Rover:  1
# final tally Blue Rover: 1
# total votes:            2
# winning choice:         0
# finalized:              true
```

## Tests

74 Foundry tests green: identity scheme (8), voter registry (13),
nullifier registry (9), verifiers (9), Merkle (7), election lifecycle (21),
system invariants (7, stateful fuzz: 256 runs x depth 100).

## License

MIT
