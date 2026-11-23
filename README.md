# ZK Voting

Private on-chain voting with zero-knowledge proofs — cast a ballot
without revealing who you are, and prove the tally without trusting
a counter.

> **Status:** in progress (project #40 of the portfolio program).

## Roadmap

- [x] Project scaffold (README roadmap, license, gitignore, CI)
- [ ] Ballot commitments (voter registration, commitment scheme, nullifiers)
- [ ] ZK proof verification (Groth16-style verifier interface, proof checks)
- [ ] Election lifecycle (create, open, close, tally)
- [ ] Double-vote protection (nullifier registry, replay rejection)
- [ ] Tally + results (verifiable counts, public results)
- [ ] Invariant fuzz tests + gas report
- [ ] Self-review checklist, then public

## Design (planned)

- Voters register once and receive a secret identity commitment.
- A ballot is a commitment plus a zero-knowledge proof that the voter
  is registered and has not voted before — the proof reveals nothing
  about which voter cast it.
- Each ballot carries a nullifier: voting twice with the same identity
  reuses the nullifier and is rejected on-chain.
- The tally is computed from the ballots alone, so anyone can verify
  the result without trusting the election operator.

## Quick start

```bash
forge build
forge test
```

## License

MIT
