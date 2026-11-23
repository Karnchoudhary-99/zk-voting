# ZK Voting

Private on-chain voting with zero-knowledge proofs — cast a ballot
without revealing who you are, and prove the tally without trusting
a counter.

> **Status:** in progress (project #40 of the portfolio program).

## Roadmap

- [x] Project scaffold (README roadmap, license, gitignore, CI)
- [x] Ballot commitments (voter registration, commitment scheme, nullifiers)
- [ ] ZK proof verification (Groth16-style verifier interface, proof checks)
- [ ] Election lifecycle (create, open, close, tally)
- [ ] Double-vote protection (nullifier registry, replay rejection)
- [ ] Tally + results (verifiable counts, public results)
- [ ] Invariant fuzz tests + gas report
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
only the hash function changes. A Merkle root over the registered
commitments (the membership structure a real circuit proves against) is
added with the election lifecycle.

## Quick start

```bash
forge build
forge test
```

Deploy the registries (simulation without `--broadcast`):

```bash
forge script script/Deploy.s.sol
```

Run the end-to-end commitment demo — registers 3 sample voters, casts
one ballot, and shows the double-vote rejection:

```bash
forge script script/Demo.s.sol
# registered voters:      3
# ballots in election 1:  1
# double vote rejected:  nullifier already spent
```

## Tests

30 Foundry tests green: identity scheme (8), voter registry (13),
nullifier registry (9).

## License

MIT
