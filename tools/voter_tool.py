"""Off-chain voter tooling for ZK Voting (project #40).

Mirrors the on-chain scheme exactly, so the election authority can build
voter sets, Merkle roots and proofs off-chain and hand them to the
contracts without a node:

* identity commitment: ``keccak256(abi.encode(secret, nullifierSecret))``
  (see ``src/Identity.sol``)
* ballot nullifier: ``keccak256(abi.encode(nullifierSecret, electionId))``
* voter root: Merkle root over the commitments with sorted-pair hashing
  and odd-leaf duplication (see ``src/Merkle.sol``)

Keccak-256 here is the original Keccak padding (suffix ``0x01``), NOT
NIST SHA-3 — the two differ, and the contracts use Keccak. The
implementation below is dependency-free pure Python so the tool runs
anywhere Python 3 runs; it is checked against on-chain values in
``test_voter_tool.py`` and against the contracts in
``test/OffchainTooling.t.sol``.

Usage (from the repo root)::

    python3 tools/voter_tool.py gen-identities --count 5 --seed 42 --out tools/fixtures/voter-set.json
    python3 tools/voter_tool.py gen-identities --count 5 --seed 42 --random-weights --out weighted-voters.json
    python3 tools/voter_tool.py weighted-leaf --commitment 0x... --weight 3
    python3 tools/voter_tool.py plan-election --voters tools/fixtures/voter-set.json \\
        --title "Best Mars Rover" --choices "Red Rover,Blue Rover" --start +1h --end +25h
    python3 tools/voter_tool.py root --voters tools/fixtures/voter-set.json
    python3 tools/voter_tool.py proof --voters tools/fixtures/voter-set.json --index 0
    python3 tools/voter_tool.py audit --ballots ballots.json --choices 2
    python3 tools/voter_tool.py irv --ballots ballots.json --choices 3
    python3 tools/voter_tool.py audit-results --results exports/election-1-results.json \\
        --ballots exports/election-1-ballots.json --voters tools/fixtures/voter-set.json --election-id 1
    python3 tools/voter_tool.py stats --results exports/election-1-results.json \\
        --ballots exports/election-1-ballots.json --voters tools/fixtures/voter-set.json --election-id 1
    python3 tools/voter_tool.py attestation-hash --results exports/election-1-results.json
    python3 tools/voter_tool.py ballot-chain --ballots exports/election-1-ballots.json --election-id 1
    python3 tools/voter_tool.py simulate-election --voters 10 --choices 3 --seed 7 \\
        --voters-out sim-voters.json --ballots-out sim-ballots.json
    python3 tools/voter_tool.py archive --results exports/election-1-results.json \\
        --ballots exports/election-1-ballots.json --voters tools/fixtures/voter-set.json \\
        --election-id 1 --out election-1-archive.json
    python3 tools/voter_tool.py verify-archive --archive election-1-archive.json
    python3 tools/voter_tool.py report --results exports/election-1-results.json \\
        --ballots exports/election-1-ballots.json --voters tools/fixtures/voter-set.json --election-id 1
    python3 tools/voter_tool.py report --archive election-1-archive.json --election-id 1
    python3 tools/voter_tool.py digest --archive election-1-archive.json --archive election-2-archive.json
    python3 tools/voter_tool.py digest --dir archives/
    python3 tools/voter_tool.py verify-receipt --results exports/election-1-results.json \\
        --ballots exports/election-1-ballots.json --voters tools/fixtures/voter-set.json \\
        --election-id 1 --receipt 0x...
    python3 tools/voter_tool.py verify-receipt --archive election-1-archive.json --receipt 0x...
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import re
import sys
import time

__all__ = [
    "keccak256",
    "compute_commitment",
    "compute_nullifier",
    "compute_weighted_leaf",
    "bind_choice_weight",
    "bind_choice_delegate",
    "matches_commitment",
    "merkle_root",
    "merkle_proof",
    "verify_proof",
    "generate_identity",
    "generate_voter_set",
    "voter_weighted_leaves",
    "save_voter_set",
    "load_voter_set",
    "audit_ballots",
    "audit_results",
    "compute_stats",
    "simulate_election",
    "plan_election",
    "pack_ranking",
    "unpack_ranking",
    "compute_irv",
    "compute_receipt",
    "receipt_for_ballot",
    "compute_attestation_hash",
    "ballot_vote_data",
    "compute_ballot_chain_genesis",
    "compute_ballot_chain_step",
    "compute_ballot_chain",
    "build_archive",
    "verify_archive",
    "build_report",
    "verify_receipt",
    "build_receipt_report",
    "build_ballot_csv",
    "build_results_csv",
    "digest_elections",
    "build_digest",
]

#: Voting modes by name, in ``ZkVoting.VotingMode`` enum order.
VOTING_MODES = {"single": 0, "approval": 1, "ranked": 2, "weighted": 3}
#: Voting mode names by ``VotingMode`` enum value.
MODE_NAMES = {value: name for name, value in VOTING_MODES.items()}

#: Order of the alt_bn128 scalar field (mirrors ``ZkVoting``'s internal
#: constant): public inputs must be below this, so the weighted ballot's
#: bound (choice, weight) input is a keccak hash reduced modulo this.
SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617

# ---------------------------------------------------------------------------
# Keccak-256 (pure Python, FIPS 202 / original Keccak padding)
# ---------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1

# Rotation offsets r[x][y] for the Rho step, lane index x + 5*y.
_ROTATION_OFFSETS = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
]

# Round constants for the Iota step (24 rounds).
_ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]


def _rol(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> list[int]:
    """The Keccak-f[1600] permutation, in place on 25 lanes."""
    for rc in _ROUND_CONSTANTS:
        # Theta
        column = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        delta = [column[(x + 4) % 5] ^ _rol(column[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= delta[x]
        # Rho + Pi
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(
                    state[x + 5 * y], _ROTATION_OFFSETS[x + 5 * y]
                )
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = moved[x + 5 * y] ^ (
                    (~moved[(x + 1) % 5 + 5 * y]) & moved[(x + 2) % 5 + 5 * y]
                )
        # Iota
        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    """Return the Keccak-256 digest of ``data`` (original Keccak padding).

    Rate is 136 bytes (1088 bits); the digest is the first 32 bytes of
    the squeezed state, little-endian per lane.
    """
    state = [0] * 25
    # Pad: append 0x01, then 0x00 bytes, then set the top bit of the last
    # byte of the final block (pad10*1).
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % 136 != 135:
        padded.append(0x00)
    padded.append(0x80)
    for offset in range(0, len(padded), 136):
        block = padded[offset:offset + 136]
        for i in range(17):
            lane = int.from_bytes(block[8 * i:8 * i + 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def _u256(value: int) -> bytes:
    """Encode a uint256 exactly like Solidity ``abi.encode`` (32-byte BE)."""
    if not 0 <= value < (1 << 256):
        raise ValueError("value %r is not a uint256" % (value,))
    return value.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# Identity scheme (mirrors src/Identity.sol)
# ---------------------------------------------------------------------------

def compute_commitment(secret: int, nullifier_secret: int) -> bytes:
    """Identity commitment: ``keccak256(abi.encode(secret, nullifierSecret))``.

    The commitment is the only thing a voter publishes when registering;
    it reveals nothing about either secret.
    """
    return keccak256(_u256(secret) + _u256(nullifier_secret))


def compute_nullifier(nullifier_secret: int, election_id: int) -> bytes:
    """Ballot nullifier: ``keccak256(abi.encode(nullifierSecret, electionId))``.

    Deterministic per (identity, election): the same identity voting
    twice in one election reuses the nullifier, so the on-chain registry
    rejects the replay — without learning which commitment voted.
    """
    return keccak256(_u256(nullifier_secret) + _u256(election_id))


def matches_commitment(commitment: bytes, secret: int, nullifier_secret: int) -> bool:
    """Check whether a commitment matches a pair of secrets."""
    return compute_commitment(secret, nullifier_secret) == commitment


def compute_weighted_leaf(commitment: bytes, weight: int) -> bytes:
    """Weighted leaf: ``keccak256(abi.encode(commitment, weight))``.

    The leaf binds a commitment to its voting weight, so a weighted
    election's voter root is a Merkle root over these leaves (see
    ``src/Identity.sol: computeWeightedLeaf``). A voter can never
    claim more weight than the leaf binds.
    """
    if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
        raise ValueError("weight must be a positive integer, got %r" % (weight,))
    return keccak256(commitment + _u256(weight))


def bind_choice_weight(choice: int, weight: int) -> int:
    """Bind a (choice, weight) pair into one field element.

    The fourth public input of a weighted ballot's proof: the
    keccak256 hash of the pair, reduced modulo the alt_bn128 scalar
    field so it is always a valid field element for the real Groth16
    verifier (a raw keccak hash can exceed the field). Mirrors
    ``ZkVoting._bindChoiceWeight`` exactly.
    """
    if not isinstance(choice, int) or isinstance(choice, bool) or choice < 0:
        raise ValueError("choice must be a non-negative integer, got %r" % (choice,))
    if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
        raise ValueError("weight must be a positive integer, got %r" % (weight,))
    return int.from_bytes(keccak256(_u256(choice) + _u256(weight)), "big") % SCALAR_FIELD


def bind_choice_delegate(choice: int, delegate_commitment: bytes) -> int:
    """Bind a (choice, delegate) pair into one field element.

    The fourth public input of a delegated ballot's proof: the
    keccak256 hash of the pair, reduced modulo the alt_bn128 scalar
    field so it is always a valid field element for the real Groth16
    verifier (a raw keccak hash can exceed the field). Mirrors
    ``ZkVoting._bindChoiceDelegate`` exactly — the same construction
    as ``bind_choice_weight``, with the delegate's identity
    commitment in place of the weight.
    """
    if not isinstance(choice, int) or isinstance(choice, bool) or choice < 0:
        raise ValueError("choice must be a non-negative integer, got %r" % (choice,))
    if not isinstance(delegate_commitment, (bytes, bytearray)) or len(delegate_commitment) != 32:
        raise ValueError("delegate_commitment must be 32 bytes, got %r" % (delegate_commitment,))
    return int.from_bytes(keccak256(_u256(choice) + bytes(delegate_commitment)), "big") % SCALAR_FIELD


def compute_receipt(nullifier: bytes, choice: int, election_id: int) -> bytes:
    """Ballot receipt: ``keccak256(abi.encode(nullifier, choice, electionId))``.

    The receipt is what a voter checks after the election: it is
    deterministic from the ballot's public fields, so anyone can
    recompute it from a published ballot — but only the voter who
    knows the nullifier secret can produce it in the first place.
    A voter whose receipt is absent from the published ballot list
    has proof their ballot was not counted, without revealing which
    commitment voted.
    """
    return keccak256(_u256(int.from_bytes(nullifier, "big")) + _u256(choice) + _u256(election_id))


def ballot_vote_data(ballot: dict, mode: str = "single") -> int:
    """The vote data one ballot chains and proves — its fourth public input.

    The value ``ZkVoting`` binds into the proof and steps into the
    ballot chain: the choice in single mode, the approval bitmask in
    approval mode, the packed ranking in ranked mode (a ballot's
    ``choice`` is the ranking list there), and the bound (choice,
    weight) value in weighted mode (the ballot carries a ``"weight"``).
    The same value feeds ``receipt_for_ballot`` — a receipt and a
    chain step commit to the same ballot content.
    """
    choice = ballot["choice"]
    if mode == "ranked":
        # A ballot's ``choice`` is the ranking list — unless it was
        # collected from ``BallotCast`` events, which carry the packed
        # uint256 instead; a packed value is already the vote data
        # and passes through (see ``compute_irv`` for the same
        # tolerance).
        if not isinstance(choice, int) or isinstance(choice, bool):
            choice = pack_ranking(choice)
    elif mode == "weighted":
        if "weight" not in ballot:
            raise ValueError("weighted ballot needs a 'weight' field")
        choice = bind_choice_weight(choice, ballot["weight"])
    if not isinstance(choice, int) or isinstance(choice, bool):
        raise ValueError("ballot choice must be an integer (ranked ballots need --mode ranked)")
    return choice


def receipt_for_ballot(ballot: dict, election_id: int, mode: str = "single") -> bytes:
    """Receipt of one ballot dict (``{"nullifier": "0x...", "choice": int}``).

    In ranked mode the ballot's ``choice`` is the ranking list, and the
    receipt is computed from its packed form — the value
    ``BallotCast`` carries — so pass ``mode="ranked"`` for those. In
    weighted mode the ballot also carries a ``"weight"``, and the
    receipt is computed from the bound (choice, weight) value — the
    value ``ZkVoting.castWeightedVote`` binds into the proof — so
    pass ``mode="weighted"`` for those.
    """
    return compute_receipt(
        bytes.fromhex(ballot["nullifier"][2:]), ballot_vote_data(ballot, mode), election_id
    )


def _mode_value(mode: int | str) -> int:
    """A voting mode as its ``ZkVoting.VotingMode`` enum value.

    Accepts a mode name (``"single"`` = 0, ``"approval"`` = 1,
    ``"ranked"`` = 2, ``"weighted"`` = 3) or the enum value itself.
    """
    if isinstance(mode, str):
        if mode not in VOTING_MODES:
            raise ValueError("unknown voting mode %r" % (mode,))
        return VOTING_MODES[mode]
    if isinstance(mode, int) and not isinstance(mode, bool) and 0 <= mode <= 3:
        return mode
    raise ValueError("voting mode must be a name or an enum value 0-3, got %r" % (mode,))


def compute_attestation_hash(
    election_id: int,
    mode: int | str,
    voter_root: bytes | str,
    tallies: list[int],
    total_votes: int,
    winning_choice: int,
    quorum: int,
) -> bytes:
    """Results attestation hash, mirroring ``ZkVoting.computeAttestationHash``.

    ``keccak256(abi.encode(electionId, mode, voterRoot, tallies,
    totalVotes, winningChoice, quorum))`` — the hash the authority
    anchors on-chain with ``attestResults`` after finalization, and
    the hash the auditor recomputes from the exported result to
    check the anchor. The ``abi.encode`` layout is reproduced
    exactly, including the dynamic-array encoding: the tallies sit
    behind an offset word (7 static words = 224 bytes), then a
    length word, then one word per tally. A result that differs in
    any field — a tampered tally, a different mode or quorum — hashes
    differently, so the check fails.
    """
    if isinstance(voter_root, str):
        voter_root = bytes.fromhex(voter_root[2:] if voter_root.startswith("0x") else voter_root)
    if len(voter_root) != 32:
        raise ValueError("voter_root must be 32 bytes, got %d" % len(voter_root))
    for value in list(tallies) + [election_id, total_votes, winning_choice, quorum]:
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("attestation inputs must be non-negative integers, got %r" % (value,))
    head = (
        _u256(election_id)
        + _u256(_mode_value(mode))
        + voter_root
        + _u256(7 * 32)  # offset to the dynamic tallies array
        + _u256(total_votes)
        + _u256(winning_choice)
        + _u256(quorum)
    )
    tail = _u256(len(tallies)) + b"".join(_u256(tally) for tally in tallies)
    return keccak256(head + tail)


def compute_ballot_chain_genesis(election_id: int) -> bytes:
    """Genesis head of an election's ballot chain.

    ``keccak256(abi.encode("ZkVoting.ballotChain", electionId))`` —
    mirrors ``ZkVoting.computeBallotChainGenesis`` exactly. The
    ``abi.encode`` of the label is its offset word (64 — the head
    holds two words, the offset and the election id), the election
    id, then the length word (20) and the 20 label bytes padded to
    32. The genesis binds the election id and nothing else, so a
    pre-open voter-root fix — which changes no ballot — leaves the
    chain intact.
    """
    if not isinstance(election_id, int) or isinstance(election_id, bool) or election_id < 0:
        raise ValueError("election_id must be a non-negative integer, got %r" % (election_id,))
    label = b"ZkVoting.ballotChain"
    return keccak256(
        _u256(64) + _u256(election_id) + _u256(len(label)) + label + b"\x00" * (32 - len(label))
    )


def compute_ballot_chain_step(prev_head: bytes, nullifier: bytes, vote_data: int) -> bytes:
    """One step of an election's ballot chain.

    ``keccak256(abi.encodePacked(prevHead, nullifier, voteData))`` —
    mirrors ``ZkVoting.computeBallotChainStep`` exactly. All three
    inputs are 32-byte values, so the packed encoding is
    unambiguous. ``vote_data`` is the ballot's fourth public input
    (see ``ballot_vote_data``), so the step commits to exactly what
    the proof bound the ballot to.
    """
    if len(prev_head) != 32 or len(nullifier) != 32:
        raise ValueError("chain step inputs must be 32 bytes")
    if not isinstance(vote_data, int) or isinstance(vote_data, bool) or vote_data < 0:
        raise ValueError("vote_data must be a non-negative integer, got %r" % (vote_data,))
    return keccak256(prev_head + nullifier + _u256(vote_data))


def compute_ballot_chain(ballots: list[dict], election_id: int, mode: str = "single") -> bytes:
    """Head of an election's ballot chain, recomputed from its ballots.

    Folds ``compute_ballot_chain_step`` over the ballots in the
    order given — cast order, as collected from ``BallotCast``
    events — starting from the genesis head. A ballot list that
    drops, inserts, reorders or alters a ballot recomputes to a
    different head, so comparing this against
    ``ZkVoting.ballotChainHeadOf`` is the tamper check: it must
    match exactly. ``mode`` picks the vote data per ballot (see
    ``ballot_vote_data``); an empty ballot list returns the genesis.
    """
    head = compute_ballot_chain_genesis(election_id)
    for ballot in ballots:
        nullifier = ballot["nullifier"]
        if not isinstance(nullifier, str) or not nullifier.startswith("0x"):
            raise ValueError("ballot nullifier must be a 0x hex string, got %r" % (nullifier,))
        head = compute_ballot_chain_step(head, bytes.fromhex(nullifier[2:]), ballot_vote_data(ballot, mode))
    return head


# ---------------------------------------------------------------------------
# Merkle tree (mirrors src/Merkle.sol)
# ---------------------------------------------------------------------------

def _hash_pair(a: bytes, b: bytes) -> bytes:
    """Hash one pair of nodes, smaller element first (byte-wise)."""
    return keccak256(a + b) if a < b else keccak256(b + a)


def merkle_root(leaves: list[bytes]) -> bytes:
    """Merkle root of a leaf set; ``b'\\x00' * 32`` for an empty set.

    Pairs are hashed in sorted order and an odd leaf is duplicated to
    complete the last pair — exactly like ``Merkle.computeRoot``. The
    root depends on the leaves' order: build it from the commitments in
    registration order.
    """
    if not leaves:
        return bytes(32)
    if len(leaves) == 1:
        return leaves[0]
    level = list(leaves)
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_hash_pair(left, right))
        level = next_level
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[bytes]:
    """Membership proof for the leaf at ``index`` (siblings, leaf to root)."""
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index %d out of range for %d leaves" % (index, len(leaves)))
    proof = []
    level = list(leaves)
    pos = index
    while len(level) > 1:
        sibling = pos + 1 if pos % 2 == 0 else pos - 1
        sibling = level[sibling] if sibling < len(level) else level[pos]
        proof.append(sibling)
        next_level = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_hash_pair(left, right))
        level = next_level
        pos //= 2
    return proof


def verify_proof(root: bytes, leaf: bytes, proof: list[bytes]) -> bool:
    """Check that a proof reconstructs ``root`` from ``leaf``."""
    current = leaf
    for sibling in proof:
        current = _hash_pair(current, sibling)
    return current == root


# ---------------------------------------------------------------------------
# Voter sets (generation + JSON file format)
# ---------------------------------------------------------------------------

# A voter-set file holds one object per voter:
#   {"secret": "0x...", "nullifier_secret": "0x...", "commitment": "0x..."}
# Secrets are 256-bit hex strings. WARNING: anyone holding this file can
# vote as any of these identities — it is the authority's working file
# for building the voter root, never something to publish or commit with
# real secrets. Fixtures in tools/fixtures/ use a fixed seed and are for
# tests and demos only.
#
# A weighted voter set adds a "weight" field per voter (a positive
# integer): the weighted leaf is keccak256(commitment, weight), and the
# voter root of a weighted election is built over those leaves
# (see ``compute_weighted_leaf`` / ``voter_weighted_leaves``).

def generate_identity(rng: random.Random, weight: int | None = None) -> dict:
    """Generate one voter identity (fresh random secrets + commitment).

    With ``weight`` the voter also carries a voting weight for weighted
    elections (recorded in the voter-set file as ``"weight"``).
    """
    secret = rng.getrandbits(256)
    nullifier_secret = rng.getrandbits(256)
    identity = {
        "secret": "0x%064x" % secret,
        "nullifier_secret": "0x%064x" % nullifier_secret,
        "commitment": "0x" + compute_commitment(secret, nullifier_secret).hex(),
    }
    if weight is not None:
        if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
            raise ValueError("weight must be a positive integer, got %r" % (weight,))
        identity["weight"] = weight
    return identity


def generate_voter_set(
    count: int, seed: int | None = None, weights: list[int] | str | None = None
) -> list[dict]:
    """Generate ``count`` voter identities.

    With a ``seed`` the set is reproducible (fixtures, demos); without
    one it uses system randomness. Duplicate commitments are impossible
    in practice (256-bit secrets) but are rejected defensively.

    ``weights`` assigns voting weights for weighted elections: a list
    of ``count`` positive integers (one per voter, in order), or
    ``"random"`` to draw seeded weights 1-5 (reproducible when
    ``seed`` is given). Without weights the voters carry none, and
    ``voter_weighted_leaves`` refuses the set — a weighted election
    needs weights for every voter.
    """
    if count < 1:
        raise ValueError("voter set needs at least one voter")
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    if weights == "random":
        weights = [rng.randint(1, 5) for _ in range(count)]
    elif weights is not None:
        if len(weights) != count:
            raise ValueError("need %d weights, got %d" % (count, len(weights)))
        for weight in weights:
            if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
                raise ValueError("weights must be positive integers, got %r" % (weight,))
    voters = [
        generate_identity(rng, None if weights is None else weights[i]) for i in range(count)
    ]
    commitments = [v["commitment"] for v in voters]
    if len(set(commitments)) != len(commitments):
        raise ValueError("duplicate commitment generated; retry with another seed")
    return voters


def voter_commitments(voters: list[dict]) -> list[bytes]:
    """Commitments of a voter set, in order, as raw 32-byte values."""
    return [bytes.fromhex(v["commitment"][2:]) for v in voters]


def voter_weighted_leaves(voters: list[dict]) -> list[bytes]:
    """Weighted leaves of a voter set, in order, as raw 32-byte values.

    Every voter needs a ``"weight"`` field (a positive integer); a set
    without weights raises — a weighted election's root is over
    weighted leaves, and a bare commitment has no weight to bind.
    """
    leaves = []
    for voter in voters:
        weight = voter.get("weight")
        if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
            raise ValueError("voter %s has no positive weight" % voter.get("commitment", "?"))
        leaves.append(compute_weighted_leaf(bytes.fromhex(voter["commitment"][2:]), weight))
    return leaves


def save_voter_set(path: str, voters: list[dict]) -> None:
    """Write a voter set to ``path`` as JSON (see the format note above)."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"count": len(voters), "voters": voters}, handle, indent=2)
        handle.write("\n")


def load_voter_set(path: str) -> list[dict]:
    """Read a voter set from ``path``; validates the shape minimally."""
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    voters = data["voters"]
    if not isinstance(voters, list) or not voters:
        raise ValueError("%s: 'voters' must be a non-empty list" % path)
    for voter in voters:
        for key in ("secret", "nullifier_secret", "commitment"):
            value = voter.get(key, "")
            if not (isinstance(value, str) and value.startswith("0x") and len(value) == 66):
                raise ValueError("%s: voter entry missing a 32-byte hex %r" % (path, key))
        if not matches_commitment(
            bytes.fromhex(voter["commitment"][2:]),
            int(voter["secret"], 16),
            int(voter["nullifier_secret"], 16),
        ):
            raise ValueError("%s: commitment does not match its secrets" % path)
        weight = voter.get("weight")
        if weight is not None and (not isinstance(weight, int) or isinstance(weight, bool) or weight < 1):
            raise ValueError("%s: voter weight must be a positive integer, got %r" % (path, weight))
    return voters



# ---------------------------------------------------------------------------
# Offline tally audit
# ---------------------------------------------------------------------------

def pack_ranking(ranking: list[int]) -> int:
    """Pack a ranking into one uint256, mirroring ``ZkVoting._packRanking``.

    ``ranking`` lists every choice exactly once, most preferred first.
    Each choice occupies 4 bits, the top rank in the lowest nibble,
    so at most 16 choices fit — the same cap as ``ZkVoting``. The
    packed value is the proof's fourth public input and the value
    ``BallotCast`` carries for a ranked ballot, so a receipt for a
    ranked ballot is computed from the packed ranking, not the list.
    """
    choice_count = len(ranking)
    if not 2 <= choice_count <= 16:
        raise ValueError("a ranking needs 2-16 choices, got %d" % choice_count)
    if any(not isinstance(c, int) or isinstance(c, bool) for c in ranking):
        raise ValueError("ranking entries must be integers, got %r" % (ranking,))
    if sorted(ranking) != list(range(choice_count)):
        raise ValueError("ranking must be a permutation of 0..%d, got %r" % (choice_count - 1, ranking))
    packed = 0
    for position, choice in enumerate(ranking):
        packed |= choice << (4 * position)
    return packed


def unpack_ranking(packed: int, choice_count: int) -> list[int]:
    """Unpack a ranked ballot back into its ranking list.

    The inverse of ``pack_ranking``: 4 bits per rank position, top
    rank in the lowest nibble. ``BallotCast`` carries the packed
    value for a ranked ballot, so an auditor collecting ballots from
    events unpacks them with this before counting. Rejects a value
    that is not a permutation of ``0 .. choice_count - 1`` — a
    packed ballot with a repeated, missing or out-of-range choice
    cannot have come from ``ZkVoting.castRankedVote``.
    """
    if not 2 <= choice_count <= 16:
        raise ValueError("a ranking needs 2-16 choices, got %d" % choice_count)
    if not isinstance(packed, int) or isinstance(packed, bool) or packed < 0 or packed >> (4 * choice_count) != 0:
        raise ValueError("packed ranking %r does not fit %d choices" % (packed, choice_count))
    ranking = [(packed >> (4 * position)) & 0xF for position in range(choice_count)]
    if sorted(ranking) != list(range(choice_count)):
        raise ValueError("packed ranking %r is not a permutation of 0..%d" % (packed, choice_count - 1))
    return ranking


def compute_irv(ballots: list[dict], choice_count: int) -> dict:
    """Instant-runoff winner for a ranked election, off-chain.

    Mirrors ``ZkVoting.irvWinner`` exactly: each round counts every
    ballot's top surviving choice, a choice with more than half the
    ballots wins, otherwise the lowest-tally choice is eliminated
    (ties broken by eliminating the highest-index choice among the
    tied lowest) and its ballots flow to their next surviving
    preference. Returns ``{\"winner\", \"rounds\", \"round_counts\"}``
    where ``round_counts`` is the per-round first-preference count
    per choice, so an auditor can see the count evolve.

    ``ballots`` is the same shape ``audit_ballots`` reads for ranked
    mode — ``{\"nullifier\": \"0x...\", \"choice\": [ranking list]}`` —
    but a ballot's ``choice`` may also be the packed uint256
    ``BallotCast`` carries, which is unpacked first. An invalid
    ranking (short, repeated or out-of-range choice) raises
    ``ValueError`` — it cannot have come from the contract — and an
    empty ballot list raises too (the contract reverts ``NoBallots``).

    This is the same second opinion as the on-chain view: the
    finalized winner stays the Borda winner (see ``audit_ballots``),
    and the two can disagree — Borda rewards broad second-preference
    support, IRV rewards first-preference majorities.
    """
    if choice_count < 2:
        raise ValueError("an IRV count needs at least 2 choices, got %d" % choice_count)
    if not ballots:
        raise ValueError("an IRV count needs at least one ballot")
    rankings: list[list[int]] = []
    for ballot in ballots:
        choice = ballot["choice"]
        if isinstance(choice, list):
            if (
                len(choice) != choice_count
                or any(not isinstance(c, int) or isinstance(c, bool) for c in choice)
                or sorted(choice) != list(range(choice_count))
            ):
                raise ValueError("ranking %r is not a permutation of 0..%d" % (choice, choice_count - 1))
            rankings.append(list(choice))
        elif isinstance(choice, int) and not isinstance(choice, bool):
            rankings.append(unpack_ranking(choice, choice_count))
        else:
            raise ValueError("ranked ballot choice must be a ranking list or a packed int, got %r" % (choice,))
    total = len(rankings)
    eliminated = [False] * choice_count
    remaining = choice_count
    round_counts: list[list[int]] = []
    rounds = 0
    while True:
        rounds += 1
        counts = [0] * choice_count
        for ranking in rankings:
            for choice in ranking:
                if not eliminated[choice]:
                    counts[choice] += 1
                    break
        round_counts.append(counts)
        for choice in range(choice_count):
            if not eliminated[choice] and counts[choice] * 2 > total:
                return {"winner": choice, "rounds": rounds, "round_counts": round_counts}
        lowest = min(counts[c] for c in range(choice_count) if not eliminated[c])
        victim = max(c for c in range(choice_count) if not eliminated[c] and counts[c] == lowest)
        eliminated[victim] = True
        remaining -= 1
        if remaining == 1:
            winner = next(c for c in range(choice_count) if not eliminated[c])
            return {"winner": winner, "rounds": rounds, "round_counts": round_counts}


def audit_ballots(ballots: list[dict], choice_count: int, mode: str = "single") -> dict:
    """Recompute an election tally from a ballot list, off-chain.

    ``ballots`` is a list of ``{"nullifier": "0x...", "choice": int}``
    (e.g. collected from ``BallotCast`` events). The audit recomputes
    the tallies, names the winner (ties go to the earliest choice, like
    ``ZkVoting.finalize``), and flags the two things that must never
    happen on-chain: a nullifier appearing twice, and a choice outside
    the election's range. ``valid`` is False when either is found.

    ``mode`` is ``"single"`` (default), ``"approval"``, ``"ranked"`` or
    ``"weighted"``. In approval mode each ballot's ``choice`` is a bitmask (bit ``i``
    set approves choice ``i``): a ballot is invalid when the mask is
    empty or sets a bit above the choice count, and a valid ballot adds
    one approval to every set bit. In ranked mode each ballot's
    ``choice`` is the ranking list (a permutation of the choices, most
    preferred first): a ballot is invalid when the ranking is short,
    repeats a choice, or names an out-of-range choice, and a valid
    ballot adds Borda points — ``choice_count - 1`` for the top rank,
    down to 0 for the last. In weighted mode each ballot carries a
    ``"weight"`` alongside its ``choice``: a ballot is invalid when
    the choice is out of range or the weight is missing or not a
    positive integer, and a valid ballot adds its weight to its
    choice's tally. ``total_votes`` always counts valid
    ballots — in single mode that is also the sum of the tallies, in
    approval mode the tallies can sum to more than ``total_votes``,
    in ranked mode they sum to
    ``total_votes * choice_count * (choice_count - 1) / 2``, and in
    weighted mode they sum to the total weight cast.
    """
    if choice_count < 1:
        raise ValueError("choice_count must be at least 1")
    if mode not in ("single", "approval", "ranked", "weighted"):
        raise ValueError("mode must be 'single', 'approval', 'ranked' or 'weighted', got %r" % (mode,))
    tallies = [0] * choice_count
    seen: set[str] = set()
    duplicates: list[str] = []
    invalid_choices: list = []
    invalid_weights: list = []
    valid_ballots = 0
    for ballot in ballots:
        nullifier = ballot["nullifier"]
        choice = ballot["choice"]
        if nullifier in seen and nullifier not in duplicates:
            duplicates.append(nullifier)
        seen.add(nullifier)
        if mode == "approval":
            if choice == 0 or choice >> choice_count != 0:
                invalid_choices.append(choice)
                continue
            for c in range(choice_count):
                if (choice >> c) & 1:
                    tallies[c] += 1
            valid_ballots += 1
            continue
        if mode == "ranked":
            if (
                not isinstance(choice, list)
                or len(choice) != choice_count
                or any(not isinstance(c, int) or isinstance(c, bool) for c in choice)
                or sorted(choice) != list(range(choice_count))
            ):
                invalid_choices.append(choice)
                continue
            for position, c in enumerate(choice):
                tallies[c] += choice_count - 1 - position
            valid_ballots += 1
            continue
        if mode == "weighted":
            weight = ballot.get("weight")
            if not isinstance(choice, int) or isinstance(choice, bool) or not 0 <= choice < choice_count:
                invalid_choices.append(choice)
                continue
            if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
                invalid_weights.append(weight)
                continue
            tallies[choice] += weight
            valid_ballots += 1
            continue
        if not isinstance(choice, int) or isinstance(choice, bool) or not 0 <= choice < choice_count:
            invalid_choices.append(choice)
            continue
        tallies[choice] += 1
        valid_ballots += 1
    winner = max(range(choice_count), key=lambda c: (tallies[c], -c))
    return {
        "tallies": tallies,
        "total_votes": valid_ballots,
        "winning_choice": winner,
        "duplicate_nullifiers": duplicates,
        "invalid_choices": invalid_choices,
        "invalid_weights": invalid_weights,
        "valid": not duplicates and not invalid_choices and not invalid_weights,
    }


def audit_results(results: dict, ballots: list[dict], voters: list[dict], election_id: int, mode: str = "single") -> dict:
    """Audit an exported election result against its ballots and voter set.

    ``results`` is the JSON ``script/ExportResults.s.sol`` writes from
    the chain (election id, title, choices, voter root, tallies, total,
    winner, finalized/cancelled flags); ``ballots`` is the list collected
    from ``BallotCast`` events; ``voters`` is the authority's voter set.
    Checks, each reported by name in ``checks``:

    * the exported tallies / total / winner recompute from the ballots
      (ties go to the earliest choice, like ``ZkVoting.finalize``);
    * the election was actually finalized and not cancelled;
    * no nullifier appears twice and no choice is out of range;
    * the exported voter root is the Merkle root of the voter set;
    * every ballot's nullifier derives from a registered voter's
      nullifier secret for this election — a ballot from outside the
      voter set (a phantom vote) fails the audit even if its tally
      adds up;
    * when the export carries a ``quorum`` (``script/ResultsJson.sol``
      writes it from ``ZkVoting.quorumOf``), the recomputed total
      meets it — an export without a quorum field is audited as if
      there were none, so exports written before quorums existed
      still pass;
    * when the export carries a non-zero ``attestation`` (written by
      ``script/ResultsJson.sol`` from ``ZkVoting.attestationOf``),
      the hash recomputed from the exported fields
      (``compute_attestation_hash``) matches the anchored hash — a
      tampered export fails this check even when its tallies still
      add up. An export without an attestation (not yet attested)
      skips the check.
    * when the export carries a non-zero ``ballot_chain_head``
      (written by ``script/ResultsJson.sol`` from
      ``ZkVoting.ballotChainHeadOf``), the head recomputed from the
      ballot list (``compute_ballot_chain``, in cast order) matches
      it — a ballot list that drops, inserts, reorders or alters a
      ballot fails this check even when its tallies still add up. An
      export without a chain head skips the check.
    * when the export carries a ``registered_voters`` count
      (``script/ResultsJson.sol`` writes it from
      ``ZkVoting.registeredVoterCountOf``), it matches the voter
      set the auditor holds — a declaration that disagrees with
      the set fails the audit even when its tallies still add up.
      An export without the field skips the check.

    When the export carries a ``mode`` (``script/ResultsJson.sol``
    writes the ``VotingMode`` enum value), that mode governs the
    audit — it is the on-chain truth — and the ``mode`` argument is
    only a fallback for exports written before the field existed.

    ``mode`` is ``"single"`` (default), ``"approval"``, ``"ranked"`` or
    ``"weighted"`` and must match the election's voting mode: in approval mode each
    ballot's ``choice`` is the bitmask ``ZkVoting.castApprovalVote``
    stores in its ``BallotCast`` event, and the tallies recompute
    from the set bits (see ``audit_ballots``); in ranked mode each
    ballot's ``choice`` is the ranking list, and the tallies recompute
    as Borda scores from the rank positions; in weighted mode each
    ballot carries a ``"weight"`` (from the ``WeightedBallotCast``
    event), the tallies recompute as weighted sums, and the exported
    voter root must be the Merkle root of the voter set's *weighted*
    leaves — a root over bare commitments fails the audit for a
    weighted election, exactly as it should.

    ``valid`` is True only when every check passes. A failed audit does
    not say which side is wrong — the export, the ballot list, or the
    voter set — only that they disagree, which is exactly what an
    independent auditor needs to know.
    """
    # The export's mode is the on-chain truth when present.
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choice_count = len(results["choices"])
    recomputed = audit_ballots(ballots, choice_count, mode=mode)

    if mode == "weighted":
        try:
            expected_root = merkle_root(voter_weighted_leaves(voters))
        except ValueError:
            expected_root = None
    else:
        expected_root = merkle_root(voter_commitments(voters))
    try:
        exported_root = bytes.fromhex(results["voter_root"][2:])
    except (KeyError, ValueError, IndexError, AttributeError):
        exported_root = None
    allowed_nullifiers = {
        compute_nullifier(int(v["nullifier_secret"], 16), election_id).hex() for v in voters
    }
    unknown_nullifiers = [
        b["nullifier"] for b in ballots if b["nullifier"][2:].lower() not in allowed_nullifiers
    ]

    checks = {
        "tallies_match": recomputed["tallies"] == list(results.get("tallies", [])),
        "total_matches": recomputed["total_votes"] == results.get("total_votes"),
        "winner_matches": recomputed["winning_choice"] == results.get("winning_choice"),
        "finalized": bool(results.get("finalized")) and not bool(results.get("cancelled")),
        "no_duplicate_nullifiers": not recomputed["duplicate_nullifiers"],
        "no_invalid_choices": not recomputed["invalid_choices"],
        "voter_root_matches": exported_root == expected_root,
        "all_ballots_from_registered_voters": not unknown_nullifiers,
    }
    if "quorum" in results:
        checks["quorum_met"] = recomputed["total_votes"] >= results["quorum"]
    attestation = results.get("attestation")
    if isinstance(attestation, str) and attestation.startswith("0x"):
        try:
            anchored = bytes.fromhex(attestation[2:])
            if anchored != bytes(32):
                recomputed_hash = compute_attestation_hash(
                    election_id,
                    mode,
                    exported_root,
                    list(results.get("tallies", [])),
                    results.get("total_votes", 0),
                    results.get("winning_choice", 0),
                    results.get("quorum", 0),
                )
                checks["attestation_matches"] = anchored == recomputed_hash
        except (ValueError, TypeError):
            checks["attestation_matches"] = False
    chain_head = results.get("ballot_chain_head")
    if isinstance(chain_head, str) and chain_head.startswith("0x"):
        try:
            anchored_head = bytes.fromhex(chain_head[2:])
            if anchored_head != bytes(32):
                checks["ballot_chain_matches"] = anchored_head == compute_ballot_chain(ballots, election_id, mode)
        except (ValueError, TypeError):
            checks["ballot_chain_matches"] = False
    if "registered_voters" in results:
        checks["registered_voters_match"] = results["registered_voters"] == len(voters)
    return {
        "checks": checks,
        "recomputed": recomputed,
        "unknown_nullifiers": unknown_nullifiers,
        "valid": all(checks.values()),
    }


def compute_stats(results: dict, ballots: list[dict], voters: list[dict], election_id: int, mode: str = "single") -> dict:
    """Turnout and race stats for one exported election, recomputed from its ballots.

    ``results`` is the JSON ``script/ExportResults.s.sol`` writes,
    ``ballots`` the list collected from ``BallotCast`` events and
    ``voters`` the authority's voter set — the same triple
    ``audit_results`` reads. Nothing here trusts the export's
    tallies: the tallies, total and winner are recomputed with
    ``audit_ballots``, so a tampered export reports the ballots'
    stats, not the export's.

    Returned fields:

    * ``ballots_cast`` / ``registered_voters`` / ``turnout_bps`` /
      ``turnout_pct`` — the turnout headline. ``registered_voters``
      is the export's declared count when the export carries one,
      else the size of the voter set the auditor holds; the basis
      points round down like ``ZkVoting.turnoutOf`` (0 when no
      count is declared anywhere, over 10000 when the declared
      count understates the ballots cast);
    * ``tallies`` and per-choice ``shares`` — each share is a
      choice's part of the tally total in basis points (in single
      mode the tallies sum to the ballots cast, so a share is a
      vote share; in approval mode it is a share of approvals, in
      ranked mode of Borda points, in weighted mode of weight);
    * ``leader`` / ``leader_votes`` / ``runner_up_votes`` / ``margin``
      — the live leader and its gap over the runner-up, the same
      values ``ZkVoting.leaderOf`` reports (ties go to the earliest
      choice, margin 0 on a tie);
    * ``quorum`` / ``quorum_met`` and ``finalized`` — the bar and
      whether the recomputed total clears it;
    * ``valid_ballots`` — False when the ballot list itself has a
      duplicate nullifier or an invalid choice, in which case the
      stats describe the valid ballots only.
    """
    # The export's mode is the on-chain truth when present.
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choice_count = len(results["choices"])
    recomputed = audit_ballots(ballots, choice_count, mode=mode)
    tallies = recomputed["tallies"]
    total = recomputed["total_votes"]
    declared = results.get("registered_voters")
    if isinstance(declared, int) and not isinstance(declared, bool):
        registered = declared
    else:
        registered = len(voters)
    turnout_bps = 0 if registered == 0 else (total * 10000) // registered
    leader = recomputed["winning_choice"]
    leader_votes = tallies[leader]
    runner_up = max((t for i, t in enumerate(tallies) if i != leader), default=0)
    tally_total = sum(tallies)
    shares = [
        {
            "choice": i,
            "name": results["choices"][i],
            "votes": tallies[i],
            "share_bps": 0 if tally_total == 0 else (tallies[i] * 10000) // tally_total,
        }
        for i in range(choice_count)
    ]
    quorum = results.get("quorum", 0)
    return {
        "election_id": election_id,
        "title": results.get("title"),
        "mode": mode,
        "finalized": bool(results.get("finalized")),
        "ballots_cast": total,
        "registered_voters": registered,
        "declared_registered_voters": declared,
        "turnout_bps": turnout_bps,
        "turnout_pct": turnout_bps / 100,
        "tallies": tallies,
        "shares": shares,
        "leader": leader,
        "leader_votes": leader_votes,
        "runner_up_votes": runner_up,
        "margin": leader_votes - runner_up,
        "quorum": quorum,
        "quorum_met": total >= quorum,
        "valid_ballots": recomputed["valid"],
    }


def top_winners(
    results: dict,
    ballots: list[dict],
    voters: list[dict],
    election_id: int,
    k: int,
    mode: str = "single",
) -> dict:
    """Rank the top-k choices of one exported election, recomputed from its ballots.

    ``results`` is the JSON ``script/ExportResults.s.sol`` writes,
    ``ballots`` the list collected from ``BallotCast`` events and
    ``voters`` the authority's voter set — the same triple
    ``compute_stats`` reads. Nothing here trusts the export's
    tallies: they are recomputed with ``audit_ballots``, so a
    tampered export reports the ballots' ranking, not the export's.
    ``k`` is the number of seats (1 = the winner, the choice count =
    the full ranking); ties go to the earliest choice, like
    ``ZkVoting.topWinners``. The tally kind is the election's own —
    ballots in single/approval mode, Borda points in ranked mode,
    weight in weighted mode.

    Returned fields:

    * ``winners`` — the top-k choices in rank order, each with
      ``choice``, ``name`` and ``votes``;
    * ``seats`` / ``cutoff_votes`` — k and the lowest winner's tally;
    * ``next_votes`` / ``margin`` — the best non-winner's tally
      (None when k covers every choice) and the gap over it, so a
      close race for the last seat is visible;
    * ``tallies`` / ``valid_ballots`` — the recomputed tallies and
      whether the ballot list itself was clean.
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choice_count = len(results["choices"])
    if k < 1 or k > choice_count:
        raise ValueError(f"seats must be between 1 and {choice_count}, got {k}")
    recomputed = audit_ballots(ballots, choice_count, mode=mode)
    tallies = recomputed["tallies"]
    order = sorted(range(choice_count), key=lambda i: (-tallies[i], i))
    winners = order[:k]
    cutoff = tallies[winners[-1]]
    next_votes = tallies[order[k]] if k < choice_count else None
    return {
        "election_id": election_id,
        "title": results.get("title"),
        "mode": mode,
        "finalized": bool(results.get("finalized")),
        "seats": k,
        "winners": [
            {"choice": i, "name": results["choices"][i], "votes": tallies[i]} for i in winners
        ],
        "cutoff_votes": cutoff,
        "next_votes": next_votes,
        "margin": None if next_votes is None else cutoff - next_votes,
        "tallies": tallies,
        "valid_ballots": recomputed["valid"],
    }




#: Format tag stamped on every election archive ``build_archive`` writes.
ARCHIVE_FORMAT = "zk-voting-archive/1"


def _canonical_json(value) -> bytes:
    """One canonical encoding of a JSON value, for manifest hashing.

    Sorted keys, no whitespace: the same archive content always hashes
    to the same manifest, and any reordering or reformatting of the
    file still verifies -- only a change to the *content* breaks it.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _archive_manifest(election: dict, ballots: list[dict], commitments: list[str], weights=None) -> bytes:
    """Manifest hash of an archive's content: keccak256 of the canonical JSON of the election export, the ballot list, the voter commitments and (weighted elections only) the voter weights."""
    payload = {"ballots": ballots, "commitments": commitments, "election": election}
    if weights is not None:
        payload["weights"] = weights
    return keccak256(_canonical_json(payload))


def build_archive(results: dict, ballots: list[dict], voters: list[dict], election_id: int, mode: str = "single") -> dict:
    """Bundle one election into a single self-contained archive file.

    ``results`` is the JSON ``script/ExportResults.s.sol`` writes,
    ``ballots`` the list collected from ``BallotCast`` events and
    ``voters`` the authority's voter set -- the same triple
    ``audit_results`` reads. The archive carries the election export,
    the ballots and the voter *commitments* only: voter secrets and
    nullifier secrets are never copied in, so the file is safe to
    publish -- anyone holding it can re-verify the result from public
    data alone, without the authority's private voter file.

    In weighted mode the archive also carries the per-voter weights
    (public data: the contract stores one weight per voter), because
    the voter root there is built over weighted leaves. When the
    export carries a ``mode`` field it is the on-chain truth, like in
    ``audit_results``.

    The ``manifest`` is a keccak256 hash of the canonical JSON of the
    three parts, so a tampered archive -- a flipped tally, a dropped
    ballot, a swapped commitment -- fails ``verify_archive`` even when
    each part still looks well-formed on its own.
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    commitments = []
    for voter in voters:
        commitment = voter.get("commitment")
        if not (isinstance(commitment, str) and commitment.startswith("0x") and len(commitment) == 66):
            raise ValueError("each voter needs a 32-byte hex 'commitment'")
        commitments.append(commitment)
    weights = None
    if mode == "weighted":
        weights = []
        for voter in voters:
            weight = voter.get("weight")
            if not isinstance(weight, int) or isinstance(weight, bool) or weight < 1:
                raise ValueError("weighted archives need a positive integer 'weight' per voter")
            weights.append(weight)
    archive = {
        "format": ARCHIVE_FORMAT,
        "election": results,
        "ballots": ballots,
        "commitments": commitments,
    }
    if weights is not None:
        archive["weights"] = weights
    archive["manifest"] = "0x" + _archive_manifest(results, ballots, commitments, weights).hex()
    return archive


def verify_archive(archive: dict, election_id: int | None = None) -> dict:
    """Verify a self-contained election archive from public data alone.

    Recomputes everything ``audit_results`` checks except the one
    check that needs private data: whether every ballot's nullifier
    derives from a registered voter's nullifier secret. That check
    stays with ``audit-results`` and the authority's voter set --
    nullifier secrets never enter an archive, so a phantom vote (a
    ballot from outside the voter set) is the one thing an archive
    cannot catch. Everything else is re-derived here: the manifest
    hash, the tallies / total / winner from the ballots, the voter
    root from the commitments (weighted leaves in weighted mode),
    the attestation hash and the ballot-chain head when the export
    anchors them, the quorum and the registered-voter count when the
    export declares them.

    Checks, each reported by name in ``checks``:

    * ``format_matches`` -- the archive is the format this tool writes;
    * ``manifest_matches`` -- no part of the archive was altered after
      it was built;
    * ``tallies_match`` / ``total_matches`` / ``winner_matches`` --
      the export's result recomputes from the ballots (ties go to the
      earliest choice, like ``ZkVoting.finalize``);
    * ``finalized`` -- the election was finalized and not cancelled;
    * ``no_duplicate_nullifiers`` / ``no_invalid_choices`` -- the
      ballot list itself is clean;
    * ``voter_root_matches`` -- the export's root is the Merkle root
      of the archived commitments;
    * ``attestation_matches`` / ``ballot_chain_matches`` -- when the
      export anchors them, the recomputed hashes match;
    * ``quorum_met`` / ``registered_voters_match`` -- when the export
      declares them, the recomputed total / commitment count agrees.

    ``valid`` is True only when every check passes.
    """
    election = archive.get("election")
    if not isinstance(election, dict):
        raise ValueError("archive needs an 'election' object")
    if election_id is None:
        election_id = election.get("election_id")
    if not isinstance(election_id, int) or isinstance(election_id, bool):
        raise ValueError("archive needs an integer election id")
    mode = "single"
    exported_mode = election.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    ballots = archive.get("ballots")
    commitments = archive.get("commitments")
    if not isinstance(ballots, list) or not isinstance(commitments, list):
        raise ValueError("archive needs 'ballots' and 'commitments' lists")
    weights = archive.get("weights")
    if mode == "weighted" and not isinstance(weights, list):
        weights = None

    checks = {"format_matches": archive.get("format") == ARCHIVE_FORMAT}
    try:
        checks["manifest_matches"] = archive.get("manifest") == "0x" + _archive_manifest(
            election, ballots, commitments, weights
        ).hex()
    except (ValueError, TypeError, AttributeError):
        checks["manifest_matches"] = False
    choice_count = len(election.get("choices", []))
    try:
        recomputed = audit_ballots(ballots, choice_count, mode=mode)
    except (ValueError, TypeError, KeyError):
        recomputed = {"tallies": [], "total_votes": -1, "winning_choice": -1,
                      "duplicate_nullifiers": True, "invalid_choices": True, "valid": False}
    checks["tallies_match"] = recomputed["tallies"] == list(election.get("tallies", []))
    checks["total_matches"] = recomputed["total_votes"] == election.get("total_votes")
    checks["winner_matches"] = recomputed["winning_choice"] == election.get("winning_choice")
    checks["finalized"] = bool(election.get("finalized")) and not bool(election.get("cancelled"))
    checks["no_duplicate_nullifiers"] = not recomputed["duplicate_nullifiers"]
    checks["no_invalid_choices"] = not recomputed["invalid_choices"]
    try:
        if mode == "weighted" and weights is not None and len(weights) == len(commitments):
            leaves = [
                compute_weighted_leaf(bytes.fromhex(c[2:]), w)
                for c, w in zip(commitments, weights)
            ]
        else:
            leaves = [bytes.fromhex(c[2:]) for c in commitments]
        expected_root = merkle_root(leaves)
    except (ValueError, TypeError, AttributeError):
        expected_root = None
    try:
        exported_root = bytes.fromhex(election["voter_root"][2:])
    except (KeyError, ValueError, IndexError, AttributeError, TypeError):
        exported_root = None
    checks["voter_root_matches"] = exported_root is not None and exported_root == expected_root
    attestation = election.get("attestation")
    if isinstance(attestation, str) and attestation.startswith("0x"):
        try:
            anchored = bytes.fromhex(attestation[2:])
            if anchored != bytes(32):
                recomputed_hash = compute_attestation_hash(
                    election_id,
                    mode,
                    exported_root,
                    list(election.get("tallies", [])),
                    election.get("total_votes", 0),
                    election.get("winning_choice", 0),
                    election.get("quorum", 0),
                )
                checks["attestation_matches"] = anchored == recomputed_hash
        except (ValueError, TypeError):
            checks["attestation_matches"] = False
    chain_head = election.get("ballot_chain_head")
    if isinstance(chain_head, str) and chain_head.startswith("0x"):
        try:
            anchored_head = bytes.fromhex(chain_head[2:])
            if anchored_head != bytes(32):
                checks["ballot_chain_matches"] = anchored_head == compute_ballot_chain(ballots, election_id, mode)
        except (ValueError, TypeError):
            checks["ballot_chain_matches"] = False
    if "quorum" in election:
        checks["quorum_met"] = recomputed["total_votes"] >= election["quorum"]
    if "registered_voters" in election:
        checks["registered_voters_match"] = election["registered_voters"] == len(commitments)
    return {
        "format": archive.get("format"),
        "election_id": election_id,
        "mode": mode,
        "checks": checks,
        "recomputed": recomputed,
        "valid": all(checks.values()),
    }


#: Tally-unit label per voting mode, for the report's results table.
_REPORT_UNITS = {
    "single": "Votes",
    "approval": "Approvals",
    "ranked": "Borda points",
    "weighted": "Weight",
}


def _report_escape(text) -> str:
    """Escape a choice name for a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def build_report(results, ballots, voters, election_id, mode="single", seats=1, verification=None):
    """Render a publishable Markdown report for one election.

    ``results``, ``ballots`` and ``voters`` are the same triple
    ``audit_results`` / ``compute_stats`` / ``top_winners`` read: the
    JSON ``script/ExportResults.s.sol`` writes, the ballot list
    collected from ``BallotCast`` events, and the authority's voter
    set. Nothing here trusts the export's tallies — the result table,
    the winner, the turnout and the top-k ranking are all recomputed
    from the ballots with ``compute_stats`` / ``top_winners``, so a
    tampered export reports the ballots' figures and the verification
    section says FAIL.

    ``verification`` is the audit verdict to report: when omitted it
    is computed here with ``audit_results`` (which needs the voter
    set); the archive path passes the ``verify_archive`` result
    instead, with ``voters`` as an empty list — the registered-voter
    count then comes from the export's declared count, and the
    verification ``note`` must say plainly that the phantom-vote
    check cannot run from an archive (archives carry commitments,
    not nullifier secrets). A caller passing ``verification`` is
    responsible for that note; this function renders whatever
    ``verification`` carries, including its ``note`` verbatim.

    ``seats`` is the number of top choices to rank (1 = the winner).
    In ranked mode the table counts Borda points, in approval mode
    approvals, in weighted mode weight — the unit is labelled, never
    silently called "votes". A cancelled election reports no winner;
    an election that is not finalized reports the live leader and
    says so, instead of presenting a final result.
    """
    # The export's mode is the on-chain truth when present.
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choices = results.get("choices") or []
    if not choices:
        raise ValueError("results need at least one choice")
    if seats < 1 or seats > len(choices):
        raise ValueError(f"seats must be between 1 and {len(choices)}, got {seats}")
    if verification is None:
        if not voters:
            raise ValueError(
                "build_report needs a voter set, or a verification result "
                "(archive path: pass verify_archive's result)"
            )
        verification = audit_results(results, ballots, voters, election_id, mode=mode)
    stats = compute_stats(results, ballots, voters, election_id, mode=mode)
    winners = (
        top_winners(results, ballots, voters, election_id, seats, mode=mode)
        if seats > 1
        else None
    )
    checks = verification["checks"]
    passed = sum(1 for value in checks.values() if value)
    title = results.get("title") or "Election %d" % election_id
    unit = _REPORT_UNITS.get(mode, "Votes")
    if results.get("cancelled"):
        status = "Cancelled"
    elif results.get("finalized"):
        status = "Finalized"
    else:
        status = "Not finalized"

    lines = ["# Election report: %s" % _report_escape(title), ""]
    lines.append("Election %d · mode %s · %s" % (election_id, mode, status))
    lines.append("")
    lines.append("## Result")
    lines.append("")
    lines.append("| Choice | %s | Share |" % unit)
    lines.append("| --- | ---: | ---: |")
    for share in stats["shares"]:
        lines.append(
            "| %s | %d | %.2f%% |"
            % (_report_escape(share["name"]), share["votes"], share["share_bps"] / 100)
        )
    lines.append("")
    leader_name = _report_escape(stats["shares"][stats["leader"]]["name"])
    if results.get("cancelled"):
        lines.append("No winner: the election was cancelled.")
    elif not results.get("finalized"):
        lines.append(
            "Current leader: **%s** (choice %d) — %d %s, margin %d over the "
            "runner-up. These are the live recomputed figures, not a final result."
            % (
                leader_name,
                stats["leader"],
                stats["leader_votes"],
                unit.lower(),
                stats["margin"],
            )
        )
    elif winners is not None:
        lines.append("Top %d choices:" % winners["seats"])
        lines.append("")
        for rank, winner in enumerate(winners["winners"], start=1):
            lines.append(
                "%d. **%s** (choice %d) — %d %s"
                % (rank, _report_escape(winner["name"]), winner["choice"], winner["votes"], unit.lower())
            )
        lines.append("")
        if winners["next_votes"] is None:
            lines.append("Every choice won a seat.")
        else:
            lines.append(
                "Cutoff: %d %s; the best non-winner has %d, so the margin for "
                "the last seat is %d."
                % (winners["cutoff_votes"], unit.lower(), winners["next_votes"], winners["margin"])
            )
    else:
        lines.append(
            "Winner: **%s** (choice %d) — %d %s, margin %d over the runner-up."
            % (
                leader_name,
                stats["leader"],
                stats["leader_votes"],
                unit.lower(),
                stats["margin"],
            )
        )
    lines.append("")
    lines.append("## Turnout")
    lines.append("")
    lines.append(
        "- Ballots cast: %d of %d registered voters (%.2f%% turnout)"
        % (stats["ballots_cast"], stats["registered_voters"], stats["turnout_pct"])
    )
    if stats["quorum"]:
        lines.append(
            "- Quorum: %d (%s — %d ballots cast)"
            % (
                stats["quorum"],
                "met" if stats["quorum_met"] else "not met",
                stats["ballots_cast"],
            )
        )
    else:
        lines.append("- Quorum: none set")
    lines.append("")
    lines.append("## Verification")
    lines.append("")
    lines.append(
        "All figures above are recomputed from the ballot list, not copied "
        "from the export."
    )
    lines.append("")
    lines.append("| Check | Result |")
    lines.append("| --- | --- |")
    for name, value in checks.items():
        lines.append("| %s | %s |" % (name, "PASS" if value else "FAIL"))
    lines.append("")
    lines.append(
        "**Verdict: %s — %d/%d checks passed.**"
        % ("PASS" if verification["valid"] else "FAIL", passed, len(checks))
    )
    attestation = results.get("attestation")
    if isinstance(attestation, str) and attestation.startswith("0x") and attestation != "0x" + "00" * 32:
        lines.append("")
        lines.append("- Attestation (anchored on-chain): `%s`" % attestation)
    chain_head = results.get("ballot_chain_head")
    if isinstance(chain_head, str) and chain_head.startswith("0x") and chain_head != "0x" + "00" * 32:
        lines.append("- Ballot chain head: `%s`" % chain_head)
    note = verification.get("note")
    if note:
        lines.append("")
        lines.append(note)
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Generated by `tools/voter_tool.py report`. Re-verify with "
        "`audit-results` (needs the voter set) or `verify-archive` "
        "(archive only)._"
    )
    lines.append("")
    return "\n".join(lines)


def summarize_election(results, ballots, voters, election_id, mode="single", seats=1, verification=None):
    """One normalized summary of an election, for comparison and reporting.

    ``results``, ``ballots`` and ``voters`` are the same triple
    ``build_report`` reads, and the same rules apply: nothing here trusts
    the export's tallies — the stats and the top-k ranking are recomputed
    from the ballots with ``compute_stats`` / ``top_winners``.
    ``verification`` is the audit verdict when the caller already has one
    (archive path: pass ``verify_archive``'s result, with ``voters`` as an
    empty list); otherwise it is computed here with ``audit_results``
    (which needs the voter set).

    Returned fields: ``election_id`` / ``title`` / ``mode`` / ``status``
    (Finalized, Cancelled or Not finalized) / ``choices`` / ``tallies`` /
    ``leader`` / ``leader_name`` / ``leader_votes`` / ``margin`` /
    ``ballots_cast`` / ``registered_voters`` / ``turnout_pct`` / ``quorum`` /
    ``quorum_met`` / ``winners`` (the top-k ranking in rank order) /
    ``winner_text`` (the headline name — the top-k list when seats > 1,
    "— (cancelled)" for a cancelled election, "(live leader)" when not
    finalized) / ``verification_valid`` / ``verification_passed`` /
    ``verification_total`` / ``verification_note`` / ``unit`` (the tally
    unit: votes, approvals, Borda points or weight).
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choices = results.get("choices") or []
    if not choices:
        raise ValueError("results need at least one choice")
    if seats < 1 or seats > len(choices):
        raise ValueError(f"seats must be between 1 and {len(choices)}, got {seats}")
    if verification is None:
        if not voters:
            raise ValueError(
                "summarize_election needs a voter set, or a verification result "
                "(archive path: pass verify_archive's result)"
            )
        verification = audit_results(results, ballots, voters, election_id, mode=mode)
    stats = compute_stats(results, ballots, voters, election_id, mode=mode)
    ranked = top_winners(results, ballots, voters, election_id, seats, mode=mode)
    checks = verification["checks"]
    leader_name = _report_escape(stats["shares"][stats["leader"]]["name"])
    if results.get("cancelled"):
        status = "Cancelled"
        winner_text = "— (cancelled)"
    elif seats > 1:
        status = "Finalized" if results.get("finalized") else "Not finalized"
        winner_text = ", ".join(
            "%d. %s" % (rank, _report_escape(winner["name"]))
            for rank, winner in enumerate(ranked["winners"], start=1)
        )
    elif results.get("finalized"):
        status = "Finalized"
        winner_text = leader_name
    else:
        status = "Not finalized"
        winner_text = "%s (live leader)" % leader_name
    return {
        "election_id": election_id,
        "title": results.get("title") or "Election %d" % election_id,
        "mode": mode,
        "status": status,
        "choices": list(choices),
        "tallies": list(stats["tallies"]),
        "leader": stats["leader"],
        "leader_name": stats["shares"][stats["leader"]]["name"],
        "leader_votes": stats["leader_votes"],
        "margin": stats["margin"],
        "ballots_cast": stats["ballots_cast"],
        "registered_voters": stats["registered_voters"],
        "turnout_pct": stats["turnout_pct"],
        "quorum": stats["quorum"],
        "quorum_met": stats["quorum_met"],
        "winners": [
            {"choice": winner["choice"], "name": winner["name"], "votes": winner["votes"]}
            for winner in ranked["winners"]
        ],
        "winner_text": winner_text,
        "verification_valid": bool(verification["valid"]),
        "verification_passed": sum(1 for value in checks.values() if value),
        "verification_total": len(checks),
        "verification_note": verification.get("note"),
        "unit": _REPORT_UNITS.get(mode, "Votes"),
    }


def _compare_quorum_text(summary):
    if summary["quorum"]:
        return "%d (%s)" % (summary["quorum"], "met" if summary["quorum_met"] else "not met")
    return "none set"


def compare_elections(a, b):
    """Compare two ``summarize_election`` dicts, side by side.

    Returns the row table (each row: ``field``, the two values and whether
    they match), the headline flags and the verdict:

    * ``same_choices`` — the two elections ran over the same choice list;
    * ``same_winner`` — neither election is cancelled and the winner
      (or top-k ranking) names match;
    * ``both_verified`` — both sides' verification passed;
    * ``differences`` — the field names that do not match;
    * ``verdict`` — "FAIL" when either side failed verification,
      "MATCH" when both verified and the winner matches, "DIFFER"
      otherwise. A difference in winner, turnout or mode is a finding,
      not an error — only a failed verification makes the verdict FAIL.
    """
    rows = []

    def row(field, a_value, b_value):
        rows.append({"field": field, "a": a_value, "b": b_value, "same": a_value == b_value})

    row("Title", a["title"], b["title"])
    row("Mode", a["mode"], b["mode"])
    row("Status", a["status"], b["status"])
    row("Choices", ", ".join(a["choices"]), ", ".join(b["choices"]))
    row("Ballots cast", a["ballots_cast"], b["ballots_cast"])
    row("Registered voters", a["registered_voters"], b["registered_voters"])
    row("Turnout", "%.2f%%" % a["turnout_pct"], "%.2f%%" % b["turnout_pct"])
    row("Quorum", _compare_quorum_text(a), _compare_quorum_text(b))
    row("Winner", a["winner_text"], b["winner_text"])
    row("Winner votes", a["leader_votes"], b["leader_votes"])
    row("Margin", a["margin"], b["margin"])
    row(
        "Verification",
        "PASS %d/%d" % (a["verification_passed"], a["verification_total"]),
        "PASS %d/%d" % (b["verification_passed"], b["verification_total"]),
    )
    same_choices = a["choices"] == b["choices"]
    same_winner = (
        a["status"] != "Cancelled"
        and b["status"] != "Cancelled"
        and [w["name"] for w in a["winners"]] == [w["name"] for w in b["winners"]]
    )
    both_verified = a["verification_valid"] and b["verification_valid"]
    if not both_verified:
        verdict = "FAIL"
    elif same_winner:
        verdict = "MATCH"
    else:
        verdict = "DIFFER"
    return {
        "rows": rows,
        "same_choices": same_choices,
        "same_winner": same_winner,
        "both_verified": both_verified,
        "differences": [row_["field"] for row_ in rows if not row_["same"]],
        "verdict": verdict,
    }


def build_compare(a, b):
    """Render a Markdown comparison of two ``summarize_election`` dicts.

    The headline table compares title, mode, status, choices, ballots,
    turnout, quorum, winner, margin and verification; the choice table
    underneath compares the recomputed tallies choice by choice (with the
    B−A delta when both elections share the mode and the choice list).
    Everything is recomputed from the ballots by ``summarize_election``,
    never copied from the exports — so a tampered export shows the
    ballots' figures and a FAIL verdict.
    """
    comparison = compare_elections(a, b)
    lines = [
        "# Election comparison: %s vs %s" % (_report_escape(a["title"]), _report_escape(b["title"])),
        "",
        "Election %d · mode %s · %s — vs — Election %d · mode %s · %s"
        % (a["election_id"], a["mode"], a["status"], b["election_id"], b["mode"], b["status"]),
        "",
        "## Headline",
        "",
        "| Field | Election %d | Election %d | Same? |" % (a["election_id"], b["election_id"]),
        "| --- | --- | --- | ---: |",
    ]
    for row in comparison["rows"]:
        lines.append(
            "| %s | %s | %s | %s |"
            % (
                row["field"],
                _report_escape(row["a"]),
                _report_escape(row["b"]),
                "yes" if row["same"] else "no",
            )
        )
    lines.append("")
    lines.append("## Choice tallies")
    lines.append("")
    if comparison["same_choices"]:
        if a["mode"] == b["mode"]:
            lines.append(
                "| Choice | Election %d (%s) | Election %d (%s) | Δ |"
                % (a["election_id"], a["unit"].lower(), b["election_id"], b["unit"].lower())
            )
            lines.append("| --- | ---: | ---: | ---: |")
            for name, votes_a, votes_b in zip(a["choices"], a["tallies"], b["tallies"]):
                lines.append(
                    "| %s | %d | %d | %+d |"
                    % (_report_escape(name), votes_a, votes_b, votes_b - votes_a)
                )
        else:
            lines.append(
                "The two elections ran in different modes (%s vs %s), so the "
                "tallies count different units (%s vs %s) and no delta is shown."
                % (a["mode"], b["mode"], a["unit"].lower(), b["unit"].lower())
            )
            lines.append("")
            lines.append(
                "| Choice | Election %d (%s) | Election %d (%s) |"
                % (a["election_id"], a["unit"].lower(), b["election_id"], b["unit"].lower())
            )
            lines.append("| --- | ---: | ---: |")
            for name, votes_a, votes_b in zip(a["choices"], a["tallies"], b["tallies"]):
                lines.append(
                    "| %s | %d | %d |" % (_report_escape(name), votes_a, votes_b)
                )
    else:
        lines.append(
            "The two elections ran over different choice lists, so no "
            "per-choice table is shown."
        )
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    lines.append(
        "- Both elections verified: %s" % ("yes" if comparison["both_verified"] else "no")
    )
    lines.append("- Same winner: %s" % ("yes" if comparison["same_winner"] else "no"))
    if comparison["differences"]:
        lines.append("- Differences: %s" % ", ".join(comparison["differences"]))
    else:
        lines.append("- Differences: none")
    lines.append("")
    lines.append("**Verdict: %s.**" % comparison["verdict"])
    notes = [summary["verification_note"] for summary in (a, b) if summary.get("verification_note")]
    for note in notes:
        lines.append("")
        lines.append(note)
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Generated by `tools/voter_tool.py compare`. Re-verify either side "
        "with `audit-results` (needs the voter set) or `verify-archive` "
        "(archive only)._"
    )
    lines.append("")
    return "\n".join(lines)


def _timeline_choice_label(ballot: dict, choices: list[str], mode: str) -> str:
    """One human-readable label for what a ballot voted for.

    Single mode names the choice, approval mode lists every approved
    choice, ranked mode shows the ranking most-preferred first, and
    weighted mode names the choice and its weight.
    """
    choice = ballot["choice"]
    if mode == "approval":
        approved = [choices[c] for c in range(len(choices)) if (choice >> c) & 1]
        return "approves " + ", ".join(approved) if approved else "approves nothing"
    if mode == "ranked":
        if isinstance(choice, list):
            return "ranks " + " > ".join(choices[c] for c in choice)
        return "ranks %s" % (choice,)
    if mode == "weighted":
        weight = ballot.get("weight")
        if isinstance(choice, int) and not isinstance(choice, bool) and 0 <= choice < len(choices):
            return "choice %d (%s), weight %s" % (choice, choices[choice], weight)
        return "choice %s, weight %s" % (choice, weight)
    if isinstance(choice, int) and not isinstance(choice, bool) and 0 <= choice < len(choices):
        return "choice %d (%s)" % (choice, choices[choice])
    return "choice %s" % (choice,)


def timeline_events(results, ballots, voters, election_id, mode="single", verification=None):
    """Reconstruct one election's event timeline from its ballots.

    ``results``, ``ballots`` and ``voters`` are the same triple
    ``build_report`` reads, and the same rules apply: nothing here trusts
    the export's tallies — the running tallies, the leader after each
    ballot and the final outcome are all recomputed from the ballots
    with ``audit_ballots``, so a tampered export shows the ballots'
    figures and the verification verdict says FAIL.

    The timeline is ordered by ballot-chain sequence: the export
    carries no wall-clock timestamps, so the events are numbered, not
    timed — that limitation is stated in the rendered timeline too.
    The ballot list is taken in chain order (the order the ballots
    were cast); an out-of-order list still renders, but its sequence
    is the list's order, not the chain's.

    Returned fields: ``election_id`` / ``title`` / ``mode`` / ``status``
    (Finalized, Cancelled or Not finalized) / ``choices`` /
    ``registered_voters`` / ``quorum`` / ``events`` (the created
    event, one event per ballot in order, and the closing event —
    each with ``seq`` / ``kind`` / ``detail`` / ``tallies`` /
    ``leader`` / ``leader_name`` / ``leader_votes`` / ``margin`` /
    ``ballots_cast`` / ``turnout_pct``; ballot events also carry the
    short nullifier, the choice label and ``valid`` /
    ``invalid_reason`` — a duplicate nullifier or an invalid
    choice/weight is listed but never counted) / ``milestones``
    (``quorum_reached`` at the first ballot that clears the quorum,
    and ``leader_change`` whenever the leader flips) / ``final``
    (the closing event's outcome) / ``verification_valid`` /
    ``verification_passed`` / ``verification_total``.
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choices = results.get("choices") or []
    if not choices:
        raise ValueError("results need at least one choice")
    if verification is None:
        if not voters:
            raise ValueError(
                "timeline_events needs a voter set, or a verification result "
                "(archive path: pass verify_archive's result)"
            )
        verification = audit_results(results, ballots, voters, election_id, mode=mode)
    choice_count = len(choices)
    declared = results.get("registered_voters")
    if isinstance(declared, int) and not isinstance(declared, bool):
        registered = declared
    else:
        registered = len(voters)
    quorum = results.get("quorum", 0)
    title = results.get("title") or "Election %d" % election_id
    unit = _REPORT_UNITS.get(mode, "Votes").lower()
    if results.get("cancelled"):
        status = "Cancelled"
    elif results.get("finalized"):
        status = "Finalized"
    else:
        status = "Not finalized"

    def _turnout(cast):
        return 0.0 if registered == 0 else (cast * 10000 // registered) / 100

    def _leader(tallies):
        leader = max(range(choice_count), key=lambda c: (tallies[c], -c))
        runner_up = max((t for i, t in enumerate(tallies) if i != leader), default=0)
        return leader, tallies[leader], tallies[leader] - runner_up

    events = []
    quorum_text = "quorum %d" % quorum if quorum else "quorum none"
    events.append({
        "seq": 0,
        "kind": "created",
        "detail": "%d choices · %d registered voters · %s · mode %s"
        % (choice_count, registered, quorum_text, mode),
        "tallies": [0] * choice_count,
        "leader": None,
        "leader_name": None,
        "leader_votes": 0,
        "margin": 0,
        "ballots_cast": 0,
        "turnout_pct": 0.0,
    })
    milestones = []
    running = [0] * choice_count
    cast = 0
    seen: set[str] = set()
    previous_leader = None
    quorum_hit = False
    for index, ballot in enumerate(ballots, start=1):
        nullifier = ballot["nullifier"]
        short = (
            nullifier[:6] + "…" + nullifier[-4:]
            if isinstance(nullifier, str) and len(nullifier) > 10
            else str(nullifier)
        )
        invalid_reason = None
        if nullifier in seen:
            invalid_reason = "duplicate nullifier"
        else:
            seen.add(nullifier)
            contribution = audit_ballots([ballot], choice_count, mode=mode)
            if not contribution["valid"]:
                if contribution["invalid_weights"]:
                    invalid_reason = "invalid weight"
                else:
                    invalid_reason = "invalid choice"
            else:
                for c in range(choice_count):
                    running[c] += contribution["tallies"][c]
                cast += 1
        leader, leader_votes, margin = _leader(running)
        detail = _timeline_choice_label(ballot, choices, mode) + " · `%s`" % short
        if invalid_reason is not None:
            detail += " · invalid: %s (not counted)" % invalid_reason
        events.append({
            "seq": index,
            "kind": "ballot",
            "nullifier": short,
            "choice": ballot["choice"],
            "choice_label": _timeline_choice_label(ballot, choices, mode),
            "detail": detail,
            "tallies": list(running),
            "leader": leader,
            "leader_name": choices[leader],
            "leader_votes": leader_votes,
            "margin": margin,
            "ballots_cast": cast,
            "turnout_pct": _turnout(cast),
            "valid": invalid_reason is None,
            "invalid_reason": invalid_reason,
        })
        if quorum and not quorum_hit and cast >= quorum:
            quorum_hit = True
            milestones.append({
                "seq": index,
                "kind": "quorum_reached",
                "detail": "Quorum of %d reached at ballot %d (%d %s cast)."
                % (quorum, index, cast, "ballot" if cast == 1 else "ballots"),
            })
        if previous_leader is not None and leader != previous_leader:
            if leader_votes == running[previous_leader]:
                milestones.append({
                    "seq": index,
                    "kind": "leader_change",
                    "detail": "Lead changed at ballot %d: %s took the lead on the "
                    "tie-break (both %d %s)."
                    % (index, choices[leader], leader_votes, unit),
                })
            else:
                milestones.append({
                    "seq": index,
                    "kind": "leader_change",
                    "detail": "Lead changed at ballot %d: %s (%d %s) overtook %s (%d %s)."
                    % (
                        index,
                        choices[leader], leader_votes, unit,
                        choices[previous_leader], running[previous_leader], unit,
                    ),
                })
        previous_leader = leader
    leader, leader_votes, margin = _leader(running)
    if results.get("cancelled"):
        closing_kind = "cancelled"
        closing_detail = "Election cancelled — no winner."
    elif results.get("finalized"):
        closing_kind = "finalized"
        closing_detail = (
            "Winner: %s (choice %d) — %d %s, margin %d over the runner-up."
            % (choices[leader], leader, leader_votes, unit, margin)
        )
    else:
        closing_kind = "live"
        closing_detail = (
            "Not finalized — live leader: %s (choice %d) with %d %s, margin %d. "
            "These are the live recomputed figures, not a final result."
            % (choices[leader], leader, leader_votes, unit, margin)
        )
    final = {
        "seq": len(ballots) + 1,
        "kind": closing_kind,
        "detail": closing_detail,
        "tallies": list(running),
        "leader": leader,
        "leader_name": choices[leader],
        "leader_votes": leader_votes,
        "margin": margin,
        "ballots_cast": cast,
        "turnout_pct": _turnout(cast),
    }
    events.append(final)
    checks = verification["checks"]
    return {
        "election_id": election_id,
        "title": title,
        "mode": mode,
        "status": status,
        "choices": list(choices),
        "registered_voters": registered,
        "quorum": quorum,
        "events": events,
        "milestones": milestones,
        "final": final,
        "verification_valid": verification["valid"],
        "verification_passed": sum(1 for value in checks.values() if value),
        "verification_total": len(checks),
        "verification_checks": dict(checks),
        "verification_note": verification.get("note"),
    }


def build_timeline(results, ballots, voters, election_id, mode="single", verification=None):
    """Render a publishable Markdown timeline for one election.

    The events table walks the election in ballot-chain order — created,
    every ballot with the running tallies and the leader after it, and
    the closing event — with the quorum and leader-change milestones
    underneath and the verification table at the end. Like
    ``build_report``, every figure is recomputed from the ballots by
    ``timeline_events``, never copied from the export, so a tampered
    export shows the ballots' figures and a FAIL verdict, and the
    command exits 1. The timeline carries no wall-clock times: the
    export has none, so the events are numbered in chain order and the
    output says so.
    """
    timeline = timeline_events(results, ballots, voters, election_id, mode=mode, verification=verification)
    title = timeline["title"]
    unit = _REPORT_UNITS.get(timeline["mode"], "Votes")
    lines = ["# Election timeline: %s" % _report_escape(title), ""]
    lines.append(
        "Election %d · mode %s · %s"
        % (timeline["election_id"], timeline["mode"], timeline["status"])
    )
    lines.append("")
    lines.append(
        "Ordered by ballot-chain sequence — the export carries no "
        "wall-clock timestamps, so events are numbered in the order "
        "the ballots were cast, not timed."
    )
    lines.append("")
    lines.append("## Events")
    lines.append("")
    lines.append("| Seq | Event | Detail | Tallies | Leader |")
    lines.append("| ---: | --- | --- | ---: | --- |")
    for event in timeline["events"]:
        tallies = "–".join(str(t) for t in event["tallies"])
        if event["kind"] == "created":
            name = "Election created"
            leader_cell = "—"
        elif event["kind"] == "ballot":
            name = "Ballot %d%s" % (
                event["seq"], " (invalid)" if not event["valid"] else ""
            )
            leader_cell = "%s (%d)" % (
                _report_escape(event["leader_name"]), event["leader_votes"]
            )
        else:
            name = {
                "finalized": "Finalized",
                "cancelled": "Cancelled",
                "live": "Not finalized",
            }[event["kind"]]
            leader_cell = "%s (%d)" % (
                _report_escape(event["leader_name"]), event["leader_votes"]
            )
        lines.append(
            "| %d | %s | %s | %s | %s |"
            % (
                event["seq"],
                name,
                _report_escape(event["detail"]),
                tallies,
                leader_cell,
            )
        )
    lines.append("")
    lines.append("## Milestones")
    lines.append("")
    if timeline["milestones"]:
        for milestone in timeline["milestones"]:
            lines.append("- %s" % milestone["detail"])
    else:
        lines.append(
            "No milestones: the quorum was never reached and the leader "
            "never changed."
        )
    lines.append("")
    lines.append("## Verification")
    lines.append("")
    lines.append(
        "All figures above are recomputed from the ballot list, not copied "
        "from the export."
    )
    lines.append("")
    lines.append("| Check | Result |")
    lines.append("| --- | --- |")
    for name, value in timeline["verification_checks"].items():
        lines.append("| %s | %s |" % (name, "PASS" if value else "FAIL"))
    lines.append("")
    lines.append(
        "**Verdict: %s — %d/%d checks passed.**"
        % (
            "PASS" if timeline["verification_valid"] else "FAIL",
            timeline["verification_passed"],
            timeline["verification_total"],
        )
    )
    attestation = results.get("attestation")
    if isinstance(attestation, str) and attestation.startswith("0x") and attestation != "0x" + "00" * 32:
        lines.append("")
        lines.append("- Attestation (anchored on-chain): `%s`" % attestation)
    chain_head = results.get("ballot_chain_head")
    if isinstance(chain_head, str) and chain_head.startswith("0x") and chain_head != "0x" + "00" * 32:
        lines.append("- Ballot chain head: `%s`" % chain_head)
    note = timeline.get("verification_note")
    if note:
        lines.append("")
        lines.append(note)
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Generated by `tools/voter_tool.py timeline`. Re-verify with "
        "`audit-results` (needs the voter set) or `verify-archive` "
        "(archive only)._"
    )
    lines.append("")
    return "\n".join(lines)


def digest_elections(summaries):
    """Aggregate several ``summarize_election`` dicts into one digest.

    The summaries are ordered by election id (the digest is deterministic
    no matter what order the archives were passed in). Two summaries of
    the same election id are rejected: a digest over the same election
    twice would double-count its ballots, so the caller must pick one
    archive per election. Everything here is computed from the
    summaries, which themselves are recomputed from the ballots by
    ``summarize_election`` — nothing is copied from an export.

    Returned fields: ``elections`` / ``election_ids`` / ``verified``
    (how many passed verification) / ``failed_ids`` / ``all_verified`` /
    ``verdict`` ("ALL VERIFIED" or "SOME FAILED") / ``ballots_cast`` /
    ``registered_voters`` / ``finalized`` / ``cancelled`` /
    ``not_finalized`` (counts by status).
    """
    if not summaries:
        raise ValueError("digest_elections needs at least one election summary")
    ordered = sorted(summaries, key=lambda summary: summary["election_id"])
    ids = [summary["election_id"] for summary in ordered]
    if len(set(ids)) != len(ids):
        raise ValueError(
            "digest_elections needs one summary per election, got election %d twice"
            % next(election_id for election_id in ids if ids.count(election_id) > 1)
        )
    failed = [summary["election_id"] for summary in ordered if not summary["verification_valid"]]
    return {
        "elections": len(ordered),
        "election_ids": ids,
        "verified": len(ordered) - len(failed),
        "failed_ids": failed,
        "all_verified": not failed,
        "verdict": "ALL VERIFIED" if not failed else "SOME FAILED",
        "ballots_cast": sum(summary["ballots_cast"] for summary in ordered),
        "registered_voters": sum(summary["registered_voters"] for summary in ordered),
        "finalized": sum(1 for summary in ordered if summary["status"] == "Finalized"),
        "cancelled": sum(1 for summary in ordered if summary["status"] == "Cancelled"),
        "not_finalized": sum(1 for summary in ordered if summary["status"] == "Not finalized"),
    }


def build_digest(summaries):
    """Render a Markdown digest over several ``summarize_election`` dicts.

    One row per election — title, mode, status, ballots, turnout,
    quorum, winner and verification — with the totals and the verdict
    underneath. A failed verification on any election makes the verdict
    SOME FAILED and names the failing elections; a difference between
    elections (different winners, different turnout) is not an error,
    it is just a row in the table. The archive phantom-vote note is
    carried through per election, so a reader knows which rows could
    not be checked for phantom votes.
    """
    digest = digest_elections(summaries)
    ordered = sorted(summaries, key=lambda summary: summary["election_id"])
    lines = [
        "# Election digest",
        "",
        "%d %s · %d ballots cast · %d/%d verified"
        % (
            digest["elections"],
            "election" if digest["elections"] == 1 else "elections",
            digest["ballots_cast"],
            digest["verified"],
            digest["elections"],
        ),
        "",
        "## Summary",
        "",
        "| Election | Title | Mode | Status | Ballots | Turnout | Quorum | Winner | Verification |",
        "| ---: | --- | --- | --- | ---: | ---: | --- | --- | --- |",
    ]
    for summary in ordered:
        lines.append(
            "| %d | %s | %s | %s | %d | %.2f%% | %s | %s | PASS %d/%d |"
            % (
                summary["election_id"],
                _report_escape(summary["title"]),
                summary["mode"],
                summary["status"],
                summary["ballots_cast"],
                summary["turnout_pct"],
                _compare_quorum_text(summary),
                _report_escape(summary["winner_text"]),
                summary["verification_passed"],
                summary["verification_total"],
            )
        )
    lines.append("")
    lines.append("## Totals")
    lines.append("")
    lines.append(
        "- Elections: %d (%d finalized, %d cancelled, %d not finalized)"
        % (
            digest["elections"],
            digest["finalized"],
            digest["cancelled"],
            digest["not_finalized"],
        )
    )
    lines.append(
        "- Ballots cast: %d of %d registered voters"
        % (digest["ballots_cast"], digest["registered_voters"])
    )
    lines.append(
        "- Verified: %d/%d" % (digest["verified"], digest["elections"])
    )
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    lines.append("**Verdict: %s.**" % digest["verdict"])
    if digest["failed_ids"]:
        lines.append(
            "- Failed verification: election %s"
            % ", ".join(str(election_id) for election_id in digest["failed_ids"])
        )
    notes = []
    for summary in ordered:
        note = summary.get("verification_note")
        if note and note not in notes:
            notes.append(note)
    for note in notes:
        lines.append("")
        lines.append(note)
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Generated by `tools/voter_tool.py digest`. Re-verify any "
        "election with `audit-results` (needs the voter set) or "
        "`verify-archive` (archive only)._"
    )
    lines.append("")
    return "\n".join(lines)


def verify_receipt(results, ballots, voters, receipt, election_id, mode="single"):
    """Verify one ballot receipt against the published ballots.

    ``receipt`` is the ``0x...`` hex string (or raw bytes) a voter
    computed with the ``receipt`` command from their nullifier secret
    and choice. ``results`` / ``ballots`` are the export pair
    ``audit-results`` reads; ``voters`` is the authority's voter set,
    or ``None`` when there is none — an archive carries commitments,
    not nullifier secrets, so the registered-voter check cannot run
    from it and is skipped with a note instead of silently dropped.

    Checks, each reported by name in ``checks``:

    * the export's election id is the one the receipt was computed for;
    * a published ballot has this receipt (the receipt binds the
      nullifier, the vote data and the election id, so a match means
      the ballot is in the published list);
    * the matched ballot was actually counted — a duplicate nullifier
      or an invalid choice means the receipt is present but the ballot
      did not contribute to the tally, so ``counted`` is False;
    * the election was actually finalized and not cancelled;
    * when a voter set is given, the matched ballot's nullifier
      derives from a registered voter's nullifier secret for this
      election — a receipt from outside the voter set fails even
      when the ballot is in the list.

    When the export carries a ``mode`` (``script/ResultsJson.sol``
    writes the ``VotingMode`` enum value), that mode governs the
    verification — it is the on-chain truth — and the ``mode``
    argument is only a fallback for exports written before the field
    existed.

    ``valid`` is True only when every check passes. Unlike
    ``check-receipt`` (a one-line presence check), this also says
    whether the ballot was counted, and it works from an archive.
    """
    if isinstance(receipt, str):
        if not receipt.startswith("0x"):
            raise ValueError("receipt must be a 0x-prefixed hex string or bytes")
        try:
            receipt_bytes = bytes.fromhex(receipt[2:])
        except ValueError:
            raise ValueError("receipt is not valid hex: %r" % (receipt,)) from None
    elif isinstance(receipt, (bytes, bytearray)):
        receipt_bytes = bytes(receipt)
    else:
        raise ValueError("receipt must be a 0x-prefixed hex string or bytes")
    if len(receipt_bytes) != 32:
        raise ValueError("receipt must be 32 bytes, got %d" % len(receipt_bytes))
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choice_count = len(results["choices"])
    matched = None
    position = None
    for index, ballot in enumerate(ballots):
        if receipt_for_ballot(ballot, election_id, mode) == receipt_bytes:
            matched = ballot
            position = index + 1
            break
    counted = False
    if matched is not None:
        alone = audit_ballots([matched], choice_count, mode=mode)
        occurrences = sum(
            1 for ballot in ballots if ballot["nullifier"] == matched["nullifier"]
        )
        # A duplicated nullifier is flagged by the audit but still adds
        # to its tally in audit_ballots, so "counted" needs the
        # occurrence check: with two copies of the same ballot, neither
        # copy can claim to be the one that was counted.
        counted = alone["valid"] and occurrences == 1
    checks = {
        "election_id_matches": results.get("election_id") == election_id,
        "receipt_found": matched is not None,
        "ballot_counted": counted,
        "election_finalized": bool(results.get("finalized"))
        and not bool(results.get("cancelled")),
    }
    note = None
    if voters is None:
        note = (
            "Note: no voter set was given, so the registered-voter check "
            "(the matched ballot's nullifier derives from a registered "
            "voter) could not run. Run `verify-receipt` with --voters for "
            "the full check."
        )
    else:
        allowed_nullifiers = {
            compute_nullifier(int(v["nullifier_secret"], 16), election_id).hex()
            for v in voters
        }
        checks["nullifier_from_registered_voter"] = (
            matched is not None
            and matched["nullifier"][2:].lower() in allowed_nullifiers
        )
    return {
        "receipt": "0x" + receipt_bytes.hex(),
        "election_id": election_id,
        "found": matched is not None,
        "counted": counted,
        "position": position,
        "ballot": matched,
        "checks": checks,
        "valid": all(checks.values()),
        "note": note,
    }


def build_receipt_report(results, ballots, voters, receipt, election_id, mode="single", verification=None):
    """Render a Markdown receipt-verification report.

    ``results`` / ``ballots`` / ``voters`` / ``receipt`` /
    ``election_id`` are the same inputs ``verify_receipt`` takes, and
    ``verification`` may be passed in (the archive path verifies from
    the archive's own data, where there is no voter set). The verdict
    is COUNTED when every check passes, FOUND BUT NOT COUNTED when
    the receipt is in the published list but the ballot did not
    contribute to the tally, and NOT FOUND when no published ballot
    has the receipt. The report says what the receipt proves — the
    ballot is in the published list and was counted — and what it
    does not: it never names the voter, because the receipt binds the
    nullifier, not the commitment.
    """
    if verification is None:
        verification = verify_receipt(results, ballots, voters, receipt, election_id, mode=mode)
    if results.get("cancelled"):
        status = "Cancelled"
    elif results.get("finalized"):
        status = "Finalized"
    else:
        status = "Not finalized"
    lines = [
        "# Ballot receipt verification: %s" % _report_escape(results.get("title", "")),
        "",
        "Receipt `%s` · Election %d · mode %s · %s"
        % (verification["receipt"], election_id, mode, status),
        "",
        "## Verdict",
        "",
    ]
    if verification["valid"]:
        lines.append(
            "**Verdict: COUNTED — ballot #%d of %d.**"
            % (verification["position"], len(ballots))
        )
        lines.append("")
        lines.append(
            "- Ballot: nullifier `%s`, %s."
            % (
                verification["ballot"]["nullifier"],
                _timeline_choice_label(verification["ballot"], results["choices"], mode),
            )
        )
        lines.append(
            "- The receipt is present in the published ballot list and "
            "the ballot contributed to the tally."
        )
    elif verification["found"]:
        lines.append(
            "**Verdict: FOUND BUT NOT COUNTED — ballot #%d of %d.**"
            % (verification["position"], len(ballots))
        )
        lines.append("")
        occurrences = sum(
            1
            for ballot in ballots
            if ballot["nullifier"] == verification["ballot"]["nullifier"]
        )
        if occurrences > 1:
            lines.append(
                "- The receipt is present, but its nullifier appears %d "
                "times in the published list, so neither copy can claim "
                "to be the one that was counted."
                % occurrences
            )
        else:
            lines.append(
                "- The receipt is present, but the ballot's choice is not "
                "valid for this election, so it did not contribute to "
                "the tally."
            )
        lines.append(
            "- Ballot: nullifier `%s`, %s."
            % (
                verification["ballot"]["nullifier"],
                _timeline_choice_label(verification["ballot"], results["choices"], mode),
            )
        )
    else:
        lines.append("**Verdict: NOT FOUND.**")
        lines.append("")
        lines.append(
            "- No published ballot has this receipt — either the ballot "
            "was never published, or the receipt was computed for a "
            "different election, choice or nullifier."
        )
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    lines.append("| Check | Result |")
    lines.append("| --- | --- |")
    for name, passed in verification["checks"].items():
        lines.append("| %s | %s |" % (name, "PASS" if passed else "FAIL"))
    lines.append("")
    lines.append("## What this proves — and what it does not")
    lines.append("")
    lines.append(
        "- A COUNTED verdict proves the ballot is in the published list "
        "and contributed to the tally; it does not prove who cast it — "
        "the receipt binds the nullifier, not the commitment, so the "
        "voter stays anonymous."
    )
    lines.append(
        "- A NOT FOUND verdict proves the ballot was not counted as "
        "published — the voter can show the receipt and the published "
        "list without revealing which commitment voted."
    )
    if verification["note"]:
        lines.append("")
        lines.append(verification["note"])
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Generated by `tools/voter_tool.py verify-receipt`. Re-verify "
        "the whole election with `audit-results` (needs the voter set) "
        "or `verify-archive` (archive only)._"
    )
    lines.append("")
    return "\n".join(lines)


def verify_receipts(results, ballots, voters, receipts, election_id, mode="single"):
    """Verify a batch of ballot receipts against the published ballots.

    ``receipts`` is a list of ``0x...`` hex strings (or raw bytes) —
    one per voter who wants their ballot checked, e.g. collected by
    an auditor from the voters after the election. Each receipt is
    verified exactly as ``verify_receipt`` verifies one, so the
    per-receipt entries in ``receipts`` carry the same ``checks``,
    ``found`` / ``counted`` / ``position`` / ``ballot`` fields.

    Two batch-level findings on top of the per-receipt checks:

    * a receipt submitted twice in the input — the same ballot
      claimed by two entries — is listed in ``duplicates``. A
      receipt binds one nullifier, so two voters cannot honestly
      hold the same receipt; a duplicate is a data error (or a
      copy-paste slip) in the batch, not proof of two votes.
    * ``counts`` tallies the three verdicts across the batch:
      ``counted`` (every check passed), ``found_not_counted``
      (in the published list but the ballot did not contribute to
      the tally), ``not_found`` (no published ballot has it).

    ``valid`` is True only when every receipt is COUNTED and the
    batch holds no duplicates. An empty list raises ValueError —
    a batch with nothing to check is a caller mistake, not a pass.
    ``voters`` may be ``None`` (archive input), in which case the
    registered-voter check is skipped with a note, as in
    ``verify_receipt``.
    """
    if not receipts:
        raise ValueError("at least one receipt is required")
    verifications = [
        verify_receipt(results, ballots, voters, receipt, election_id, mode=mode)
        for receipt in receipts
    ]
    counts = {"counted": 0, "found_not_counted": 0, "not_found": 0}
    for verification in verifications:
        if verification["valid"]:
            counts["counted"] += 1
        elif verification["found"]:
            counts["found_not_counted"] += 1
        else:
            counts["not_found"] += 1
    seen = set()
    duplicates = []
    for verification in verifications:
        key = verification["receipt"]
        if key in seen and key not in duplicates:
            duplicates.append(key)
        seen.add(key)
    note = None
    if voters is None:
        note = (
            "Note: no voter set was given, so the registered-voter check "
            "(the matched ballot's nullifier derives from a registered "
            "voter) could not run. Run `verify-receipts` with --voters for "
            "the full check."
        )
    return {
        "election_id": election_id,
        "receipts": verifications,
        "total": len(verifications),
        "counts": counts,
        "duplicates": duplicates,
        "valid": all(v["valid"] for v in verifications) and not duplicates,
        "note": note,
    }


def build_receipts_report(results, ballots, voters, receipts, election_id, mode="single", verification=None):
    """Render a Markdown batch receipt-verification report.

    ``results`` / ``ballots`` / ``voters`` / ``receipts`` /
    ``election_id`` are the same inputs ``verify_receipts`` takes, and
    ``verification`` may be passed in (the archive path verifies from
    the archive's own data, where there is no voter set). The verdict
    is ALL COUNTED when every receipt is COUNTED and the batch holds
    no duplicates, otherwise SOME FAILED with the per-verdict counts.
    Each receipt gets one row: its verdict, the ballot's position and
    choice when found, and the failing checks when not counted — so
    an auditor sees at a glance which voters' ballots did not land.
    The report never names the voter behind a receipt: a receipt
    binds the nullifier, not the commitment.
    """
    if verification is None:
        verification = verify_receipts(results, ballots, voters, receipts, election_id, mode=mode)
    if results.get("cancelled"):
        status = "Cancelled"
    elif results.get("finalized"):
        status = "Finalized"
    else:
        status = "Not finalized"
    counts = verification["counts"]
    lines = [
        "# Batch ballot receipt verification: %s" % _report_escape(results.get("title", "")),
        "",
        "%d receipts · Election %d · mode %s · %s"
        % (verification["total"], election_id, mode, status),
        "",
        "## Verdict",
        "",
    ]
    if verification["valid"]:
        lines.append(
            "**Verdict: ALL COUNTED — %d of %d receipts.**"
            % (counts["counted"], verification["total"])
        )
    else:
        lines.append(
            "**Verdict: SOME FAILED — %d counted, %d found but not counted, "
            "%d not found, %d duplicate.**"
            % (
                counts["counted"],
                counts["found_not_counted"],
                counts["not_found"],
                len(verification["duplicates"]),
            )
        )
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Verdict | Receipts |")
    lines.append("| --- | --- |")
    lines.append("| COUNTED | %d |" % counts["counted"])
    lines.append("| FOUND BUT NOT COUNTED | %d |" % counts["found_not_counted"])
    lines.append("| NOT FOUND | %d |" % counts["not_found"])
    lines.append("| Duplicate submissions | %d |" % len(verification["duplicates"]))
    lines.append("")
    lines.append("## Receipts")
    lines.append("")
    lines.append("| Receipt | Verdict | Ballot | Choice |")
    lines.append("| --- | --- | --- | --- |")
    for entry in verification["receipts"]:
        if entry["valid"]:
            verdict = "COUNTED"
        elif entry["found"]:
            verdict = "FOUND BUT NOT COUNTED"
        else:
            verdict = "NOT FOUND"
        if entry["found"]:
            position = "#%d of %d" % (entry["position"], len(ballots))
            choice = _timeline_choice_label(entry["ballot"], results["choices"], mode)
        else:
            position = "—"
            choice = "—"
        lines.append(
            "| `%s` | %s | %s | %s |"
            % (entry["receipt"], verdict, position, choice)
        )
    lines.append("")
    if verification["duplicates"]:
        lines.append("## Duplicates")
        lines.append("")
        lines.append(
            "The following receipts were submitted more than once in the "
            "batch, so the same ballot was claimed twice:"
        )
        lines.append("")
        for duplicate in verification["duplicates"]:
            lines.append("- `%s`" % duplicate)
        lines.append("")
    failing = [
        entry for entry in verification["receipts"] if not entry["valid"]
    ]
    if failing:
        lines.append("## Failing checks")
        lines.append("")
        for entry in failing:
            failed = [
                name for name, passed in entry["checks"].items() if not passed
            ]
            lines.append("- `%s`: %s" % (entry["receipt"], ", ".join(failed)))
        lines.append("")
    lines.append("## What this proves — and what it does not")
    lines.append("")
    lines.append(
        "- A COUNTED verdict proves the ballot is in the published list "
        "and contributed to the tally; it does not prove who cast it — "
        "the receipt binds the nullifier, not the commitment, so the "
        "voters stay anonymous."
    )
    lines.append(
        "- A NOT FOUND verdict proves the ballot was not counted as "
        "published — the voter can show the receipt and the published "
        "list without revealing which commitment voted."
    )
    if verification["note"]:
        lines.append("")
        lines.append(verification["note"])
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append(
        "_Generated by `tools/voter_tool.py verify-receipts`. Re-verify "
        "the whole election with `audit-results` (needs the voter set) "
        "or `verify-archive` (archive only)._"
    )
    lines.append("")
    return "\n".join(lines)


def _csv_choice(ballot: dict, mode: str) -> str:
    """One ballot's choice as a CSV cell.

    Single, approval and weighted ballots carry an integer; a ranked
    ballot carries the ranking list, written most-preferred first
    with ``>`` between choices (``"0>2>1"``).
    """
    choice = ballot["choice"]
    if mode == "ranked" and isinstance(choice, list):
        return ">".join(str(c) for c in choice)
    return str(choice)


def build_ballot_csv(results, ballots, election_id, mode="single"):
    """Render the published ballots as CSV, one row per ballot.

    Columns: ``index`` (1-based, in published order), ``nullifier``,
    ``choice`` (the raw choice — a bitmask in approval mode, the
    ``>``-joined ranking in ranked mode), ``choice_label`` (the
    human-readable label, see ``_timeline_choice_label``), ``weight``
    (weighted mode only, blank otherwise), ``vote_data`` (the value
    the proof binds and the ballot chain steps — see
    ``ballot_vote_data``), and ``receipt`` (see ``receipt_for_ballot``).

    A ballot whose vote data cannot be derived — a non-integer
    choice, a ranking that is not a permutation, a weighted ballot
    without a weight — is still exported (the CSV is a dump of what
    was published, and it must never fail on published data), with
    its ``vote_data`` and ``receipt`` cells left blank. An
    out-of-range integer choice still derives both (the receipt binds
    the vote data as published); it is the audit, not the export,
    that says it did not count. The export command pairs this with
    the audit verdict, so a blank receipt cell is never mistaken
    for a clean ballot.
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    rows = io.StringIO()
    writer = csv.writer(rows, lineterminator="\n")
    writer.writerow(["index", "nullifier", "choice", "choice_label", "weight", "vote_data", "receipt"])
    for index, ballot in enumerate(ballots, start=1):
        try:
            vote_data = ballot_vote_data(ballot, mode)
            receipt = "0x" + receipt_for_ballot(ballot, election_id, mode).hex()
        except ValueError:
            vote_data = ""
            receipt = ""
        weight = ballot.get("weight", "") if mode == "weighted" else ""
        writer.writerow([
            index,
            ballot["nullifier"],
            _csv_choice(ballot, mode),
            _timeline_choice_label(ballot, results["choices"], mode),
            weight,
            vote_data,
            receipt,
        ])
    return rows.getvalue()


def build_results_csv(results, ballots, election_id, mode="single"):
    """Render the recomputed result as CSV, one row per choice.

    Columns: ``choice_index``, ``choice`` (the choice name as
    exported), ``votes`` and ``share_pct`` (the share of the tally
    total, two decimals). The tallies are recomputed from the ballots
    by ``audit_ballots`` — never copied from the export — so a
    tampered export still shows the ballots' figures. A ``TOTAL`` row
    closes the table with the sum of the votes column and 100.00%.
    In approval mode the tallies can sum to more than the ballot
    count (one ballot approves several choices) and in ranked mode
    they are Borda points, so the share is of the tally total, not
    of the ballots cast.
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    choice_count = len(results["choices"])
    recomputed = audit_ballots(ballots, choice_count, mode=mode)
    total = sum(recomputed["tallies"])
    rows = io.StringIO()
    writer = csv.writer(rows, lineterminator="\n")
    writer.writerow(["choice_index", "choice", "votes", "share_pct"])
    for index, (choice, votes) in enumerate(zip(results["choices"], recomputed["tallies"])):
        share = (100.0 * votes / total) if total else 0.0
        writer.writerow([index, choice, votes, "%.2f" % share])
    writer.writerow(["TOTAL", "", total, "100.00"])
    return rows.getvalue()


def _write_csv_export(results, ballots, election_id, mode, verification, out_dir, note=None):
    """Write ``ballots.csv`` + ``results.csv`` + ``summary.json`` into ``out_dir``; print the summary.

    ``verification`` is the ``audit_results`` (export triple) or
    ``verify_archive`` (archive) verdict for this election. The files
    are written even when verification fails — an auditor needs the
    ballots' figures for a failed election too — and the summary
    names the failing checks, so a failed export is never mistaken
    for a clean one. Returns the summary dict.
    """
    exported_mode = results.get("mode")
    if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
        mode = MODE_NAMES.get(exported_mode, mode)
    if results.get("cancelled"):
        status = "Cancelled"
    elif results.get("finalized"):
        status = "Finalized"
    else:
        status = "Not finalized"
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "ballots.csv"), "w", encoding="utf-8", newline="") as handle:
        handle.write(build_ballot_csv(results, ballots, election_id, mode=mode))
    with open(os.path.join(out_dir, "results.csv"), "w", encoding="utf-8", newline="") as handle:
        handle.write(build_results_csv(results, ballots, election_id, mode=mode))
    summary = {
        "out_dir": out_dir,
        "election_id": election_id,
        "title": results.get("title", ""),
        "mode": mode,
        "status": status,
        "ballots": len(ballots),
        "choices": len(results["choices"]),
        "valid": verification["valid"],
        "failed_checks": [
            name for name, passed in verification["checks"].items() if not passed
        ],
        "files": ["ballots.csv", "results.csv", "summary.json"],
    }
    if note is not None:
        summary["note"] = note
    with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")
    print(json.dumps(summary, indent=2))
    return summary


def simulate_election(
    voter_count: int,
    choice_count: int,
    seed: int | None = None,
    election_id: int = 1,
    turnout: float = 1.0,
    quorum: int = 0,
    mode: str = "single",
) -> dict:
    """Simulate a whole election off-chain, end to end.

    Generates a voter set (seeded when ``seed`` is given), builds its
    Merkle root, then has a ``turnout`` fraction of the voters cast
    ballots with random choices — in a shuffled casting order, like a
    real election day. The result carries the voter set, the root, the
    ballot list (``{"nullifier": "0x...", "choice": int}``, the same
    shape ``audit`` and ``audit-results`` read), each voter's ballot
    receipt, the recomputed tally, the ballot-chain head for the
    simulated ballots, and the full ``audit_results`` verdict on the
    simulated result (tallies, finalization, duplicates, voter root,
    quorum, attestation and ballot-chain checks).

    ``mode`` is ``"single"`` (default), ``"approval"``, ``"ranked"`` or
    ``"weighted"``: in approval mode each ballot approves a random non-empty subset of
    the choices, carried as a bitmask in the ballot's ``choice`` field
    — the same shape ``ZkVoting.castApprovalVote`` emits in
    ``BallotCast``. In ranked mode each ballot ranks every choice in a
    random order, carried as a ranking list in the ballot's ``choice``
    field; the receipt is computed from the packed ranking, the same
    value ``ZkVoting.castRankedVote`` emits in ``BallotCast``. In
    weighted mode each voter gets a seeded weight 1-5, the root is
    built over the weighted leaves, and each ballot carries its
    voter's weight in a ``"weight"`` field — the same shape
    ``ZkVoting.castWeightedVote`` emits in ``WeightedBallotCast``;
    the receipt is computed from the bound (choice, weight) value.
    In ranked mode the result also carries the instant-runoff winner
    under ``"irv"`` (see ``compute_irv``) next to the Borda tally, so
    a simulation where the two methods disagree is visible at a
    glance.

    The point is a dry run before a real election: the authority can
    generate a voter set, hand the root to ``ZkVoting.createElection``,
    and check that the ballots the tool produces audit cleanly — and
    a demo or test can run an election without touching a chain. The
    simulation deliberately has no proofs (there is no circuit yet,
    see the README): ballots here are nullifier + choice only, which
    is exactly what the on-chain ``BallotCast`` events carry.
    """
    if voter_count < 1:
        raise ValueError("simulation needs at least one voter")
    if choice_count < 2:
        raise ValueError("an election needs at least 2 choices (ZkVoting.MIN_CHOICES)")
    if not 0.0 <= turnout <= 1.0:
        raise ValueError("turnout must be between 0.0 and 1.0, got %r" % (turnout,))
    if quorum < 0:
        raise ValueError("quorum must be at least 0, got %r" % (quorum,))

    voters = generate_voter_set(voter_count, seed=seed, weights="random" if mode == "weighted" else None)
    root = (
        merkle_root(voter_weighted_leaves(voters))
        if mode == "weighted"
        else merkle_root(voter_commitments(voters))
    )

    # A separate stream from identity generation, so the same seed
    # reproduces the same voters AND the same ballots.
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    order = list(range(voter_count))
    rng.shuffle(order)
    voting_count = int(round(voter_count * turnout))

    ballots: list[dict] = []
    receipts: dict[int, str] = {}
    for index in order[:voting_count]:
        voter = voters[index]
        if mode == "approval":
            choice = rng.randrange(1, 1 << choice_count)
        elif mode == "ranked":
            choice = list(range(choice_count))
            rng.shuffle(choice)
        else:
            choice = rng.randrange(choice_count)
        nullifier = compute_nullifier(int(voter["nullifier_secret"], 16), election_id)
        ballot: dict = {"nullifier": "0x" + nullifier.hex(), "choice": choice}
        if mode == "weighted":
            ballot["weight"] = voter["weight"]
        ballots.append(ballot)
        if mode == "ranked":
            receipt_choice = pack_ranking(choice)
        elif mode == "weighted":
            receipt_choice = bind_choice_weight(choice, voter["weight"])
        else:
            receipt_choice = choice
        receipts[index] = "0x" + compute_receipt(nullifier, receipt_choice, election_id).hex()

    recomputed = audit_ballots(ballots, choice_count, mode=mode)
    chain_head = compute_ballot_chain(ballots, election_id, mode)
    results = {
        "election_id": election_id,
        "title": "Simulated election",
        "choices": ["Choice %d" % c for c in range(choice_count)],
        "voter_root": "0x" + root.hex(),
        "tallies": recomputed["tallies"],
        "total_votes": recomputed["total_votes"],
        "winning_choice": recomputed["winning_choice"],
        "quorum": quorum,
        "finalized": True,
        "cancelled": False,
        "ballot_chain_head": "0x" + chain_head.hex(),
    }
    audit = audit_results(results, ballots, voters, election_id, mode=mode)
    simulated = {
        "election_id": election_id,
        "mode": mode,
        "voters": voters,
        "voter_root": "0x" + root.hex(),
        "ballots": ballots,
        "receipts": receipts,
        "tallies": recomputed["tallies"],
        "total_votes": recomputed["total_votes"],
        "winning_choice": recomputed["winning_choice"],
        "quorum": quorum,
        "quorum_met": recomputed["total_votes"] >= quorum,
        "ballot_chain_head": "0x" + chain_head.hex(),
        "audit": audit,
    }
    if mode == "ranked" and ballots:
        # The Borda winner is the finalized result; the IRV winner is
        # the second opinion printed next to it, so a simulation that
        # splits the two methods is visible at a glance.
        simulated["irv"] = compute_irv(ballots, choice_count)
    return simulated

# ---------------------------------------------------------------------------
# Election planning (operator flow: voter set -> CreateElection script)
# ---------------------------------------------------------------------------

_TIME_UNITS = {"m": 60, "h": 3600, "d": 86400, "w": 604800}


def _parse_time(value: int | str, now: int) -> int:
    """Parse a time argument into a unix timestamp.

    An integer (or integer string) is a unix timestamp as-is; a
    relative value like ``"+1h"``, ``"+30m"``, ``"+2d"`` or ``"+1w"``
    means that far from ``now``. Relative times are how an operator
    normally plans an election ("open in an hour, close in a day").
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    text = str(value).strip()
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    match = re.fullmatch(r"\+(\d+)([mhdw])", text)
    if not match:
        raise ValueError("time %r must be a unix timestamp or +<n>m/h/d/w" % (value,))
    return now + int(match.group(1)) * _TIME_UNITS[match.group(2)]


def plan_election(
    voters: list[dict],
    title: str,
    choices: list[str],
    mode: str = "single",
    start: int | str = "+1h",
    end: int | str = "+25h",
    registration_deadline: int | str | None = None,
    verifier: str | None = None,
    now: int | None = None,
) -> dict:
    """Plan an election from a voter set: root, window and script command.

    Computes the voter root (over the weighted leaves when
    ``mode`` is ``"weighted"``, over the bare commitments otherwise),
    validates the same rules ``ZkVoting`` enforces — 2-16 non-empty
    choices, a window that opens after registration closes and ends
    in the future — and returns the plan as a dict, including the
    ``forge script`` command that creates the election
    (``script/CreateElection.s.sol`` reads the same values from the
    environment). The plan is what the operator reviews before
    creating the election: the root is the commitment to the voter
    set, so check it against the published set before broadcasting.
    """
    if mode not in ("single", "approval", "ranked", "weighted"):
        raise ValueError("mode must be 'single', 'approval', 'ranked' or 'weighted', got %r" % (mode,))
    if not title or not title.strip():
        raise ValueError("title must not be empty")
    if not 2 <= len(choices) <= 16:
        raise ValueError("an election needs 2-16 choices, got %d" % len(choices))
    if any(not c or not c.strip() for c in choices):
        raise ValueError("choices must be non-empty strings, got %r" % (choices,))
    if verifier is not None and not re.fullmatch(r"0x[0-9a-fA-F]{40}", verifier):
        raise ValueError("verifier must be a 0x address, got %r" % (verifier,))

    now = int(time.time()) if now is None else now
    voting_start = _parse_time(start, now)
    voting_end = _parse_time(end, now)
    deadline = _parse_time(registration_deadline, now) if registration_deadline is not None else voting_start
    if deadline > voting_start:
        raise ValueError("registration deadline (%d) is after the voting start (%d)" % (deadline, voting_start))
    if voting_start >= voting_end:
        raise ValueError("voting start (%d) must be before voting end (%d)" % (voting_start, voting_end))
    if voting_end <= now:
        raise ValueError("voting end (%d) is in the past" % (voting_end,))

    root = (
        merkle_root(voter_weighted_leaves(voters))
        if mode == "weighted"
        else merkle_root(voter_commitments(voters))
    )
    env = {
        "TITLE": title,
        "CHOICES": ",".join(choices),
        "VOTER_ROOT": "0x" + root.hex(),
        "MODE": mode,
        "REGISTRATION_DEADLINE": str(deadline),
        "VOTING_START": str(voting_start),
        "VOTING_END": str(voting_end),
    }
    if verifier is not None:
        env["VERIFIER"] = verifier
    command = " ".join("%s=%s" % (key, _shell_quote(value)) for key, value in env.items())
    command += " forge script script/CreateElection.s.sol"
    return {
        "title": title,
        "choices": list(choices),
        "mode": mode,
        "voter_root": "0x" + root.hex(),
        "voters": len(voters),
        "registration_deadline": deadline,
        "voting_start": voting_start,
        "voting_end": voting_end,
        "verifier": verifier,
        "forge_command": command,
    }


def _shell_quote(value: str) -> str:
    """Quote one env value for the shell (single quotes, escaped)."""
    return "'" + value.replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def _parse_hex(text: str) -> bytes:
    if not text.startswith("0x"):
        raise ValueError("expected a 0x-prefixed hex value, got %r" % text)
    return bytes.fromhex(text[2:])


def _parse_u256(text: str) -> int:
    value = int(text, 0)
    if not 0 <= value < (1 << 256):
        raise ValueError("%r is not a uint256" % text)
    return value


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; see the module docstring for examples."""
    parser = argparse.ArgumentParser(
        prog="voter_tool.py",
        description="Off-chain voter tooling for ZK Voting (commitments, roots, proofs, audits).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("gen-identities", help="generate a voter set and save it as JSON")
    gen.add_argument("--count", type=int, required=True)
    gen.add_argument("--seed", type=int, default=None, help="reproducible set when given")
    gen.add_argument("--weights", default=None,
                     help="comma-separated weights, one per voter (weighted elections)")
    gen.add_argument("--random-weights", action="store_true",
                     help="draw seeded weights 1-5 per voter (weighted elections)")
    gen.add_argument("--out", required=True)

    weighted_leaf = sub.add_parser("weighted-leaf", help="compute a weighted leaf for a commitment + weight")
    weighted_leaf.add_argument("--commitment", required=True, help="0x hex identity commitment")
    weighted_leaf.add_argument("--weight", type=int, required=True)

    bind_delegate = sub.add_parser(
        "bind-choice-delegate",
        help="bind a (choice, delegate commitment) pair into the field element a delegated ballot proves",
    )
    bind_delegate.add_argument("--choice", type=int, required=True)
    bind_delegate.add_argument("--delegate-commitment", required=True, help="0x hex identity commitment of the delegate")

    commitment = sub.add_parser("commitment", help="compute an identity commitment")
    commitment.add_argument("--secret", required=True)
    commitment.add_argument("--nullifier-secret", required=True)

    nullifier = sub.add_parser("nullifier", help="compute a ballot nullifier")
    nullifier.add_argument("--nullifier-secret", required=True)
    nullifier.add_argument("--election-id", type=int, required=True)

    root = sub.add_parser("root", help="compute the Merkle root of a voter set")
    root.add_argument("--voters", required=True)

    proof = sub.add_parser("proof", help="compute a membership proof for one voter")
    proof.add_argument("--voters", required=True)
    proof.add_argument("--index", type=int, required=True)

    audit = sub.add_parser("audit", help="recompute a tally from a ballot list and check it")
    audit.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    audit.add_argument("--choices", type=int, required=True)
    audit.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                       help="voting mode: single (default), approval (choice is a bitmask), ranked (choice is a ranking list), or weighted (ballot carries a weight)")

    irv = sub.add_parser("irv", help="instant-runoff winner for a ranked election, recomputed from its ballots")
    irv.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": [ranking list]}]} (choice may also be the packed uint256 BallotCast carries)")
    irv.add_argument("--choices", type=int, required=True)

    audit_results_p = sub.add_parser(
        "audit-results",
        help="audit an exported election result against its ballots and voter set",
    )
    audit_results_p.add_argument("--results", required=True, help="JSON file written by script/ExportResults.s.sol")
    audit_results_p.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    audit_results_p.add_argument("--voters", required=True, help="voter-set JSON file")
    audit_results_p.add_argument("--election-id", type=int, required=True)
    audit_results_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                                 help="voting mode of the exported election (default single; the export's own mode field wins when present)")

    stats_p = sub.add_parser(
        "stats",
        help="turnout and race stats for an exported election, recomputed from its ballots",
    )
    stats_p.add_argument("--results", required=True, help="JSON file written by script/ExportResults.s.sol")
    stats_p.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    stats_p.add_argument("--voters", required=True, help="voter-set JSON file")
    stats_p.add_argument("--election-id", type=int, required=True)
    stats_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                         help="voting mode of the exported election (default single; the export's own mode field wins when present)")

    top_winners_p = sub.add_parser(
        "top-winners",
        help="rank the top-k choices of an exported election, recomputed from its ballots",
    )
    top_winners_p.add_argument("--results", required=True, help="JSON file written by script/ExportResults.s.sol")
    top_winners_p.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    top_winners_p.add_argument("--voters", required=True, help="voter-set JSON file")
    top_winners_p.add_argument("--election-id", type=int, required=True)
    top_winners_p.add_argument("--seats", type=int, required=True, help="number of seats (1 = the winner)")
    top_winners_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                               help="voting mode of the exported election (default single; the export's own mode field wins when present)")

    attestation_hash_p = sub.add_parser(
        "attestation-hash",
        help="compute the attestation hash of an exported result (compare with ZkVoting.attestationOf)",
    )
    attestation_hash_p.add_argument("--results", required=True, help="JSON file written by script/ExportResults.s.sol")
    attestation_hash_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                                    help="voting mode (default single; the export's own mode field wins when present)")

    ballot_chain_p = sub.add_parser(
        "ballot-chain",
        help="recompute an election's ballot-chain head from its ballots (compare with ZkVoting.ballotChainHeadOf)",
    )
    ballot_chain_p.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    ballot_chain_p.add_argument("--election-id", type=int, required=True)
    ballot_chain_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                                help="voting mode (default single)")

    archive_p = sub.add_parser(
        "archive",
        help="bundle an election into one self-contained archive file (public data only, no voter secrets)",
    )
    archive_p.add_argument("--results", required=True, help="export JSON from script/ExportResults.s.sol")
    archive_p.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    archive_p.add_argument("--voters", required=True, help="voter-set JSON (only commitments are copied in)")
    archive_p.add_argument("--election-id", type=int, required=True)
    archive_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                           help="voting mode (default single; the export's mode field wins when present)")
    archive_p.add_argument("--out", required=True, help="where to write the archive JSON")

    verify_archive_p = sub.add_parser(
        "verify-archive",
        help="verify a self-contained election archive from public data alone (exit 1 when any check fails)",
    )
    verify_archive_p.add_argument("--archive", required=True, help="archive JSON written by the archive command")
    verify_archive_p.add_argument("--election-id", type=int, default=None,
                                  help="election id (default: the one in the archive)")

    report_p = sub.add_parser(
        "report",
        help="render a publishable Markdown election report (exit 1 when verification fails)",
    )
    report_p.add_argument("--results", default=None, help="export JSON from script/ExportResults.s.sol")
    report_p.add_argument("--ballots", default=None, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    report_p.add_argument("--voters", default=None, help="voter-set JSON file")
    report_p.add_argument("--archive", default=None,
                          help="archive JSON written by the archive command (alternative to --results/--ballots/--voters)")
    report_p.add_argument("--election-id", type=int, default=None,
                          help="election id (default: the one in the archive; required without --archive)")
    report_p.add_argument("--seats", type=int, default=1, help="number of top choices to rank (1 = the winner)")
    report_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                          help="voting mode (default single; the export's mode field wins when present)")
    report_p.add_argument("--out", default=None, help="where to write the report (default: print to stdout)")

    compare_p = sub.add_parser(
        "compare",
        help="compare two elections side by side as Markdown (exit 1 when either side fails verification)",
    )
    for _suffix in ("a", "b"):
        compare_p.add_argument(
            "--results-" + _suffix, default=None,
            help="export JSON from script/ExportResults.s.sol (side %s)" % _suffix.upper(),
        )
        compare_p.add_argument(
            "--ballots-" + _suffix, default=None,
            help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]} (side %s)" % _suffix.upper(),
        )
        compare_p.add_argument(
            "--voters-" + _suffix, default=None,
            help="voter-set JSON file (side %s)" % _suffix.upper(),
        )
        compare_p.add_argument(
            "--archive-" + _suffix, default=None,
            help="archive JSON written by the archive command (side %s, alternative to --results/--ballots/--voters)" % _suffix.upper(),
        )
        compare_p.add_argument(
            "--election-id-" + _suffix, type=int, default=None,
            help="election id (side %s; default: the one in the archive; required without --archive)" % _suffix.upper(),
        )
        compare_p.add_argument(
            "--mode-" + _suffix, choices=["single", "approval", "ranked", "weighted"], default="single",
            help="voting mode (side %s; default single; the export's mode field wins when present)" % _suffix.upper(),
        )
    compare_p.add_argument("--seats", type=int, default=1,
                           help="number of top choices to rank on each side (1 = the winner)")
    compare_p.add_argument("--out", default=None, help="where to write the comparison (default: print to stdout)")

    timeline_p = sub.add_parser(
        "timeline",
        help="render the election timeline as Markdown: every ballot in chain order with running tallies (exit 1 when verification fails)",
    )
    timeline_p.add_argument("--results", default=None, help="export JSON from script/ExportResults.s.sol")
    timeline_p.add_argument("--ballots", default=None, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    timeline_p.add_argument("--voters", default=None, help="voter-set JSON file")
    timeline_p.add_argument("--archive", default=None,
                            help="archive JSON written by the archive command (alternative to --results/--ballots/--voters)")
    timeline_p.add_argument("--election-id", type=int, default=None,
                            help="election id (default: the one in the archive; required without --archive)")
    timeline_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                            help="voting mode (default single; the export's mode field wins when present)")
    timeline_p.add_argument("--out", default=None, help="where to write the timeline (default: print to stdout)")

    digest_p = sub.add_parser(
        "digest",
        help="render a Markdown digest over several election archives: one row per election, totals and an ALL VERIFIED / SOME FAILED verdict (exit 1 when any verification fails)",
    )
    digest_p.add_argument("--archive", action="append", default=None,
                          help="archive JSON written by the archive command (repeatable)")
    digest_p.add_argument("--dir", default=None,
                          help="directory of archive JSON files (every *.json in it is read, sorted by name)")
    digest_p.add_argument("--seats", type=int, default=1,
                          help="number of top choices to rank on each side (1 = the winner)")
    digest_p.add_argument("--out", default=None, help="where to write the digest (default: print to stdout)")

    verify_receipt_p = sub.add_parser(
        "verify-receipt",
        help="verify one ballot receipt against the published ballots: found, counted, finalized and registered-voter checks as Markdown (exit 1 when any check fails)",
    )
    verify_receipt_p.add_argument("--results", default=None, help="export JSON from script/ExportResults.s.sol")
    verify_receipt_p.add_argument("--ballots", default=None, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    verify_receipt_p.add_argument("--voters", default=None, help="voter-set JSON file")
    verify_receipt_p.add_argument("--archive", default=None,
                                  help="archive JSON written by the archive command (alternative to --results/--ballots/--voters)")
    verify_receipt_p.add_argument("--election-id", type=int, default=None,
                                  help="election id (default: the one in the archive; required without --archive)")
    verify_receipt_p.add_argument("--receipt", default=None, help="ballot receipt as a 0x-prefixed hex string")
    verify_receipt_p.add_argument("--receipt-file", default=None,
                                  help="JSON file holding the receipt: {\"receipt\": \"0x...\"} (alternative to --receipt)")
    verify_receipt_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                                  help="voting mode (default single; the export's mode field wins when present)")
    verify_receipt_p.add_argument("--out", default=None, help="where to write the report (default: print to stdout)")

    verify_receipts_p = sub.add_parser(
        "verify-receipts",
        help="verify a batch of ballot receipts against the published ballots: per-receipt verdicts plus counts and duplicate detection as Markdown (exit 1 when any receipt fails or is duplicated)",
    )
    verify_receipts_p.add_argument("--results", default=None, help="export JSON from script/ExportResults.s.sol")
    verify_receipts_p.add_argument("--ballots", default=None, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    verify_receipts_p.add_argument("--voters", default=None, help="voter-set JSON file")
    verify_receipts_p.add_argument("--archive", default=None,
                                  help="archive JSON written by the archive command (alternative to --results/--ballots/--voters)")
    verify_receipts_p.add_argument("--election-id", type=int, default=None,
                                  help="election id (default: the one in the archive; required without --archive)")
    verify_receipts_p.add_argument("--receipt", action="append", default=None,
                                  help="ballot receipt as a 0x-prefixed hex string (repeatable)")
    verify_receipts_p.add_argument("--receipts", default=None,
                                  help="JSON file holding the receipts: {\"receipts\": [\"0x...\", ...]} or a bare list [\"0x...\", ...] (alternative to --receipt)")
    verify_receipts_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                                  help="voting mode (default single; the export's mode field wins when present)")
    verify_receipts_p.add_argument("--out", default=None, help="where to write the report (default: print to stdout)")

    export_csv_p = sub.add_parser(
        "export-csv",
        help="export an election as CSV for auditors: ballots.csv (one row per ballot with receipts) and results.csv (recomputed tallies and shares), plus a summary.json (exit 1 when verification fails)",
    )
    export_csv_p.add_argument("--results", default=None, help="export JSON from script/ExportResults.s.sol")
    export_csv_p.add_argument("--ballots", default=None, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    export_csv_p.add_argument("--voters", default=None, help="voter-set JSON file")
    export_csv_p.add_argument("--archive", default=None,
                              help="archive JSON written by the archive command (alternative to --results/--ballots/--voters)")
    export_csv_p.add_argument("--election-id", type=int, default=None,
                              help="election id (required without --archive)")
    export_csv_p.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                              help="voting mode (default single; the export's mode field wins when present)")
    export_csv_p.add_argument("--out-dir", required=True, help="directory to write ballots.csv, results.csv and summary.json into (created if needed)")

    verify = sub.add_parser("verify", help="verify a membership proof against a root")
    verify.add_argument("--root", required=True)
    verify.add_argument("--leaf", required=True)
    verify.add_argument("--proof", required=True, help="comma-separated 0x hex siblings")

    receipt = sub.add_parser("receipt", help="compute your ballot receipt from your nullifier secret")
    receipt.add_argument("--nullifier-secret", required=True)
    receipt.add_argument("--election-id", type=int, required=True)
    receipt.add_argument("--choice", type=int, required=True)

    check_receipt = sub.add_parser(
        "check-receipt", help="check whether a receipt appears in a published ballot list"
    )
    check_receipt.add_argument("--receipt", required=True, help="0x hex receipt from the receipt command")
    check_receipt.add_argument("--ballots", required=True, help="JSON file: {\"ballots\": [{\"nullifier\": \"0x...\", \"choice\": 0}]}")
    check_receipt.add_argument("--election-id", type=int, required=True)
    check_receipt.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                               help="voting mode of the ballot list (default single; ranked packs the ranking first, weighted binds choice+weight)")

    pack_ranking_p = sub.add_parser("pack-ranking", help="pack a ranking into the uint256 a ranked ballot carries")
    pack_ranking_p.add_argument("--ranking", required=True,
                               help="comma-separated ranking, most preferred first, e.g. 2,0,1")

    simulate = sub.add_parser(
        "simulate-election",
        help="simulate a whole election off-chain: voter set, root, ballots, tally + audit",
    )
    simulate.add_argument("--voters", type=int, required=True, help="number of voters to generate")
    simulate.add_argument("--choices", type=int, required=True, help="number of choices (at least 2)")
    simulate.add_argument("--seed", type=int, default=None, help="reproducible simulation when given")
    simulate.add_argument("--election-id", type=int, default=1)
    simulate.add_argument("--turnout", type=float, default=1.0, help="fraction of voters who cast a ballot (0.0-1.0)")
    simulate.add_argument("--quorum", type=int, default=0, help="minimum turnout for the result to count (0 = none)")
    simulate.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                          help="voting mode: single (default), approval (bitmask ballots), ranked (ranking-list ballots), or weighted (weight per ballot)")
    simulate.add_argument("--voters-out", required=True, help="where to write the voter-set JSON")
    simulate.add_argument("--ballots-out", required=True, help="where to write the ballots JSON")

    plan = sub.add_parser(
        "plan-election",
        help="plan an election from a voter set: root, window and the forge script command",
    )
    plan.add_argument("--voters", required=True, help="voter-set JSON file")
    plan.add_argument("--title", required=True)
    plan.add_argument("--choices", required=True, help="comma-separated choices, e.g. 'Red Rover,Blue Rover'")
    plan.add_argument("--mode", choices=["single", "approval", "ranked", "weighted"], default="single",
                      help="voting mode (default single; weighted builds the root over weighted leaves)")
    plan.add_argument("--start", default="+1h", help="voting start: unix timestamp or +<n>m/h/d/w (default +1h)")
    plan.add_argument("--end", default="+25h", help="voting end: unix timestamp or +<n>m/h/d/w (default +25h)")
    plan.add_argument("--registration-deadline", default=None,
                      help="registration deadline: unix timestamp or +<n>m/h/d/w (default: voting start)")
    plan.add_argument("--verifier", default=None, help="0x address of the verifier to pin (default: contract default)")

    args = parser.parse_args(argv)
    try:
        if args.command == "gen-identities":
            if args.weights is not None and args.random_weights:
                raise ValueError("pass --weights or --random-weights, not both")
            weights: list[int] | str | None = None
            if args.weights is not None:
                weights = [int(part.strip()) for part in args.weights.split(",") if part.strip()]
            elif args.random_weights:
                weights = "random"
            voters = generate_voter_set(args.count, seed=args.seed, weights=weights)
            save_voter_set(args.out, voters)
            print("wrote %d voters to %s" % (len(voters), args.out))
        elif args.command == "weighted-leaf":
            print(_hex(compute_weighted_leaf(_parse_hex(args.commitment), args.weight)))
        elif args.command == "bind-choice-delegate":
            print(bind_choice_delegate(args.choice, _parse_hex(args.delegate_commitment)))
        elif args.command == "commitment":
            print(_hex(compute_commitment(_parse_u256(args.secret), _parse_u256(args.nullifier_secret))))
        elif args.command == "nullifier":
            print(_hex(compute_nullifier(_parse_u256(args.nullifier_secret), args.election_id)))
        elif args.command == "root":
            print(_hex(merkle_root(voter_commitments(load_voter_set(args.voters)))))
        elif args.command == "proof":
            voters = load_voter_set(args.voters)
            leaves = voter_commitments(voters)
            print(json.dumps({"leaf": _hex(leaves[args.index]),
                              "proof": [_hex(p) for p in merkle_proof(leaves, args.index)]}))
        elif args.command == "audit":
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            result = audit_ballots(ballot_list, args.choices, mode=args.mode)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 1
        elif args.command == "irv":
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            result = compute_irv(ballot_list, args.choices)
            print(json.dumps(result, indent=2))
            return 0
        elif args.command == "audit-results":
            with open(args.results, encoding="utf-8") as handle:
                results = json.load(handle)
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            voters = load_voter_set(args.voters)
            result = audit_results(results, ballot_list, voters, args.election_id, mode=args.mode)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 1
        elif args.command == "stats":
            with open(args.results, encoding="utf-8") as handle:
                results = json.load(handle)
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            voters = load_voter_set(args.voters)
            result = compute_stats(results, ballot_list, voters, args.election_id, mode=args.mode)
            print(json.dumps(result, indent=2))
            return 0
        elif args.command == "top-winners":
            with open(args.results, encoding="utf-8") as handle:
                results = json.load(handle)
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            voters = load_voter_set(args.voters)
            result = top_winners(results, ballot_list, voters, args.election_id, args.seats, mode=args.mode)
            print(json.dumps(result, indent=2))
            return 0
        elif args.command == "attestation-hash":
            with open(args.results, encoding="utf-8") as handle:
                results = json.load(handle)
            mode = args.mode
            exported_mode = results.get("mode")
            if isinstance(exported_mode, int) and not isinstance(exported_mode, bool):
                mode = MODE_NAMES.get(exported_mode, mode)
            print(_hex(compute_attestation_hash(
                results["election_id"],
                mode,
                results["voter_root"],
                list(results["tallies"]),
                results["total_votes"],
                results["winning_choice"],
                results.get("quorum", 0),
            )))
        elif args.command == "archive":
            with open(args.results, encoding="utf-8") as handle:
                results = json.load(handle)
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            voters = load_voter_set(args.voters)
            archive = build_archive(results, ballot_list, voters, args.election_id, mode=args.mode)
            with open(args.out, "w", encoding="utf-8") as handle:
                json.dump(archive, handle, indent=2)
                handle.write("\n")
            print(json.dumps({
                "archive": args.out,
                "election_id": args.election_id,
                "mode": archive["election"].get("mode", args.mode),
                "ballots": len(ballot_list),
                "voters": len(voters),
                "manifest": archive["manifest"],
            }, indent=2))
            return 0
        elif args.command == "verify-archive":
            with open(args.archive, encoding="utf-8") as handle:
                archive = json.load(handle)
            result = verify_archive(archive, election_id=args.election_id)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 1
        elif args.command == "report":
            if args.archive is not None:
                if args.results is not None or args.ballots is not None or args.voters is not None:
                    raise ValueError("report takes either --archive or --results/--ballots/--voters, not both")
                with open(args.archive, encoding="utf-8") as handle:
                    archive = json.load(handle)
                result = verify_archive(archive, election_id=args.election_id)
                results = archive["election"]
                ballot_list = archive["ballots"]
                # The archive carries commitments, not nullifier secrets,
                # so the phantom-vote check cannot run from it: say so in
                # the report instead of silently dropping the check.
                verification = {
                    "checks": result["checks"],
                    "valid": result["valid"],
                    "note": (
                        "Note: this report was built from an archive, so the "
                        "phantom-vote check (every ballot from a registered "
                        "voter) could not run — archives carry commitments, "
                        "not nullifier secrets. Run `audit-results` with the "
                        "voter set for the full check."
                    ),
                }
                report = build_report(
                    results, ballot_list, [], result["election_id"],
                    mode=result["mode"], seats=args.seats, verification=verification,
                )
                valid = result["valid"]
                election_id = result["election_id"]
            else:
                if args.results is None or args.ballots is None or args.voters is None:
                    raise ValueError("report needs --results, --ballots and --voters, or --archive")
                if args.election_id is None:
                    raise ValueError("report needs --election-id without --archive")
                with open(args.results, encoding="utf-8") as handle:
                    results = json.load(handle)
                with open(args.ballots, encoding="utf-8") as handle:
                    ballot_list = json.load(handle)["ballots"]
                voters = load_voter_set(args.voters)
                verification = audit_results(results, ballot_list, voters, args.election_id, mode=args.mode)
                report = build_report(
                    results, ballot_list, voters, args.election_id,
                    mode=args.mode, seats=args.seats, verification=verification,
                )
                valid = verification["valid"]
                election_id = args.election_id
            if args.out is not None:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(report)
                print(json.dumps({"report": args.out, "election_id": election_id, "valid": valid}, indent=2))
            else:
                print(report)
            return 0 if valid else 1
        elif args.command == "compare":
            sides = []
            for tag in ("a", "b"):
                results_path = getattr(args, "results_" + tag)
                ballots_path = getattr(args, "ballots_" + tag)
                voters_path = getattr(args, "voters_" + tag)
                archive_path = getattr(args, "archive_" + tag)
                election_id = getattr(args, "election_id_" + tag)
                mode = getattr(args, "mode_" + tag)
                if archive_path is not None:
                    if results_path is not None or ballots_path is not None or voters_path is not None:
                        raise ValueError(
                            "compare takes either --archive-%s or --results-%s/--ballots-%s/--voters-%s, not both"
                            % (tag, tag, tag, tag)
                        )
                    with open(archive_path, encoding="utf-8") as handle:
                        archive = json.load(handle)
                    result = verify_archive(archive, election_id=election_id)
                    # The archive carries commitments, not nullifier secrets,
                    # so the phantom-vote check cannot run from it: say so in
                    # the comparison instead of silently dropping the check.
                    verification = {
                        "checks": result["checks"],
                        "valid": result["valid"],
                        "note": (
                            "Note: election %d was compared from an archive, so the "
                            "phantom-vote check (every ballot from a registered "
                            "voter) could not run — archives carry commitments, "
                            "not nullifier secrets. Run `audit-results` with the "
                            "voter set for the full check." % result["election_id"]
                        ),
                    }
                    sides.append(summarize_election(
                        archive["election"], archive["ballots"], [], result["election_id"],
                        mode=result["mode"], seats=args.seats, verification=verification,
                    ))
                else:
                    if results_path is None or ballots_path is None or voters_path is None:
                        raise ValueError(
                            "compare needs --results-%s, --ballots-%s and --voters-%s, or --archive-%s"
                            % (tag, tag, tag, tag)
                        )
                    if election_id is None:
                        raise ValueError(
                            "compare needs --election-id-%s without --archive-%s" % (tag, tag)
                        )
                    with open(results_path, encoding="utf-8") as handle:
                        results = json.load(handle)
                    with open(ballots_path, encoding="utf-8") as handle:
                        ballot_list = json.load(handle)["ballots"]
                    voters = load_voter_set(voters_path)
                    sides.append(summarize_election(
                        results, ballot_list, voters, election_id, mode=mode, seats=args.seats,
                    ))
            comparison = compare_elections(sides[0], sides[1])
            markdown = build_compare(sides[0], sides[1])
            if args.out is not None:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(markdown)
                print(json.dumps({
                    "compare": args.out,
                    "a": sides[0]["election_id"],
                    "b": sides[1]["election_id"],
                    "valid": comparison["both_verified"],
                    "same_winner": comparison["same_winner"],
                    "verdict": comparison["verdict"],
                }, indent=2))
            else:
                print(markdown)
            return 0 if comparison["both_verified"] else 1
        elif args.command == "timeline":
            if args.archive is not None:
                if args.results is not None or args.ballots is not None or args.voters is not None:
                    raise ValueError("timeline takes either --archive or --results/--ballots/--voters, not both")
                with open(args.archive, encoding="utf-8") as handle:
                    archive = json.load(handle)
                result = verify_archive(archive, election_id=args.election_id)
                results = archive["election"]
                ballot_list = archive["ballots"]
                # The archive carries commitments, not nullifier secrets,
                # so the phantom-vote check cannot run from it: say so in
                # the timeline instead of silently dropping the check.
                verification = {
                    "checks": result["checks"],
                    "valid": result["valid"],
                    "note": (
                        "Note: this timeline was built from an archive, so the "
                        "phantom-vote check (every ballot from a registered "
                        "voter) could not run — archives carry commitments, "
                        "not nullifier secrets. Run `audit-results` with the "
                        "voter set for the full check."
                    ),
                }
                markdown = build_timeline(
                    results, ballot_list, [], result["election_id"],
                    mode=result["mode"], verification=verification,
                )
                valid = result["valid"]
                election_id = result["election_id"]
            else:
                if args.results is None or args.ballots is None or args.voters is None:
                    raise ValueError("timeline needs --results, --ballots and --voters, or --archive")
                if args.election_id is None:
                    raise ValueError("timeline needs --election-id without --archive")
                with open(args.results, encoding="utf-8") as handle:
                    results = json.load(handle)
                with open(args.ballots, encoding="utf-8") as handle:
                    ballot_list = json.load(handle)["ballots"]
                voters = load_voter_set(args.voters)
                verification = audit_results(results, ballot_list, voters, args.election_id, mode=args.mode)
                markdown = build_timeline(
                    results, ballot_list, voters, args.election_id,
                    mode=args.mode, verification=verification,
                )
                valid = verification["valid"]
                election_id = args.election_id
            if args.out is not None:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(markdown)
                print(json.dumps({"timeline": args.out, "election_id": election_id, "valid": valid}, indent=2))
            else:
                print(markdown)
            return 0 if valid else 1
        elif args.command == "digest":
            paths: list[str] = []
            if args.archive:
                paths.extend(args.archive)
            if args.dir is not None:
                if not os.path.isdir(args.dir):
                    raise ValueError("digest --dir is not a directory: %s" % args.dir)
                paths.extend(
                    os.path.join(args.dir, name)
                    for name in sorted(os.listdir(args.dir))
                    if name.endswith(".json") and os.path.isfile(os.path.join(args.dir, name))
                )
            seen: set[str] = set()
            unique_paths = []
            for path in paths:
                resolved = os.path.abspath(path)
                if resolved not in seen:
                    seen.add(resolved)
                    unique_paths.append(path)
            if not unique_paths:
                raise ValueError("digest needs --archive or --dir with archive files")
            summaries = []
            for path in unique_paths:
                with open(path, encoding="utf-8") as handle:
                    archive = json.load(handle)
                result = verify_archive(archive)
                # The archive carries commitments, not nullifier secrets,
                # so the phantom-vote check cannot run from it: say so in
                # the digest instead of silently dropping the check.
                verification = {
                    "checks": result["checks"],
                    "valid": result["valid"],
                    "note": (
                        "Note: election %d was digested from an archive, so the "
                        "phantom-vote check (every ballot from a registered "
                        "voter) could not run — archives carry commitments, "
                        "not nullifier secrets. Run `audit-results` with the "
                        "voter set for the full check." % result["election_id"]
                    ),
                }
                summaries.append(summarize_election(
                    archive["election"], archive["ballots"], [], result["election_id"],
                    mode=result["mode"], seats=args.seats, verification=verification,
                ))
            digest = digest_elections(summaries)
            markdown = build_digest(summaries)
            if args.out is not None:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(markdown)
                print(json.dumps({
                    "digest": args.out,
                    "elections": digest["election_ids"],
                    "verified": digest["verified"],
                    "total": digest["elections"],
                    "valid": digest["all_verified"],
                    "verdict": digest["verdict"],
                }, indent=2))
            else:
                print(markdown)
            return 0 if digest["all_verified"] else 1
        elif args.command == "verify-receipt":
            receipt = args.receipt
            if args.receipt_file is not None:
                if receipt is not None:
                    raise ValueError("verify-receipt takes either --receipt or --receipt-file, not both")
                with open(args.receipt_file, encoding="utf-8") as handle:
                    receipt_data = json.load(handle)
                receipt = receipt_data.get("receipt")
                if not isinstance(receipt, str):
                    raise ValueError("receipt file must hold {\"receipt\": \"0x...\"}")
            if receipt is None:
                raise ValueError("verify-receipt needs --receipt or --receipt-file")
            if args.archive is not None:
                if args.results is not None or args.ballots is not None or args.voters is not None:
                    raise ValueError("verify-receipt takes either --archive or --results/--ballots/--voters, not both")
                with open(args.archive, encoding="utf-8") as handle:
                    archive = json.load(handle)
                archive_result = verify_archive(archive, election_id=args.election_id)
                results = archive["election"]
                ballot_list = archive["ballots"]
                election_id = archive_result["election_id"]
                mode = archive_result["mode"]
                verification = verify_receipt(
                    results, ballot_list, None, receipt, election_id, mode=mode
                )
                # The receipt verdict is over the archive's own data, so
                # a failed archive verification must not be hidden by a
                # passing receipt verdict: say so in the report and fail
                # the exit code.
                archive_valid = archive_result["valid"]
                if not archive_valid:
                    failed = [
                        name for name, passed in archive_result["checks"].items()
                        if not passed
                    ]
                    warning = (
                        "Warning: this archive failed verification (%s) — "
                        "the receipt verdict above is over data that "
                        "disagrees with its own attestation or ballot chain."
                        % ", ".join(failed)
                    )
                    verification["note"] = (
                        (verification["note"] + " " + warning)
                        if verification["note"] else warning
                    )
                voters = None
            else:
                if args.results is None or args.ballots is None or args.voters is None:
                    raise ValueError("verify-receipt needs --results, --ballots and --voters, or --archive")
                if args.election_id is None:
                    raise ValueError("verify-receipt needs --election-id without --archive")
                with open(args.results, encoding="utf-8") as handle:
                    results = json.load(handle)
                with open(args.ballots, encoding="utf-8") as handle:
                    ballot_list = json.load(handle)["ballots"]
                voters = load_voter_set(args.voters)
                election_id = args.election_id
                mode = args.mode
                verification = verify_receipt(
                    results, ballot_list, voters, receipt, election_id, mode=mode
                )
                archive_valid = True
            report = build_receipt_report(
                results, ballot_list, voters, receipt, election_id,
                mode=mode, verification=verification,
            )
            if args.out is not None:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(report)
                print(json.dumps({
                    "report": args.out,
                    "election_id": election_id,
                    "receipt": verification["receipt"],
                    "found": verification["found"],
                    "counted": verification["counted"],
                    "valid": verification["valid"] and archive_valid,
                }, indent=2))
            else:
                print(report)
            return 0 if verification["valid"] and archive_valid else 1
        elif args.command == "verify-receipts":
            receipts = args.receipt
            if args.receipts is not None:
                if receipts is not None:
                    raise ValueError("verify-receipts takes either --receipt or --receipts, not both")
                with open(args.receipts, encoding="utf-8") as handle:
                    receipts_data = json.load(handle)
                if isinstance(receipts_data, dict):
                    receipts = receipts_data.get("receipts")
                else:
                    receipts = receipts_data
                if not isinstance(receipts, list) or not all(
                    isinstance(receipt, str) for receipt in receipts
                ):
                    raise ValueError(
                        "receipts file must hold {\"receipts\": [\"0x...\", ...]} or a bare list of receipts"
                    )
            if receipts is None:
                raise ValueError("verify-receipts needs --receipt or --receipts")
            if args.archive is not None:
                if args.results is not None or args.ballots is not None or args.voters is not None:
                    raise ValueError("verify-receipts takes either --archive or --results/--ballots/--voters, not both")
                with open(args.archive, encoding="utf-8") as handle:
                    archive = json.load(handle)
                archive_result = verify_archive(archive, election_id=args.election_id)
                results = archive["election"]
                ballot_list = archive["ballots"]
                election_id = archive_result["election_id"]
                mode = archive_result["mode"]
                verification = verify_receipts(
                    results, ballot_list, None, receipts, election_id, mode=mode
                )
                # The batch verdict is over the archive's own data, so
                # a failed archive verification must not be hidden by a
                # passing batch verdict: say so in the report and fail
                # the exit code.
                archive_valid = archive_result["valid"]
                if not archive_valid:
                    failed = [
                        name for name, passed in archive_result["checks"].items()
                        if not passed
                    ]
                    warning = (
                        "Warning: this archive failed verification (%s) — "
                        "the receipt verdicts above are over data that "
                        "disagrees with its own attestation or ballot chain."
                        % ", ".join(failed)
                    )
                    verification["note"] = (
                        (verification["note"] + " " + warning)
                        if verification["note"] else warning
                    )
                voters = None
            else:
                if args.results is None or args.ballots is None or args.voters is None:
                    raise ValueError("verify-receipts needs --results, --ballots and --voters, or --archive")
                if args.election_id is None:
                    raise ValueError("verify-receipts needs --election-id without --archive")
                with open(args.results, encoding="utf-8") as handle:
                    results = json.load(handle)
                with open(args.ballots, encoding="utf-8") as handle:
                    ballot_list = json.load(handle)["ballots"]
                voters = load_voter_set(args.voters)
                election_id = args.election_id
                mode = args.mode
                verification = verify_receipts(
                    results, ballot_list, voters, receipts, election_id, mode=mode
                )
                archive_valid = True
            report = build_receipts_report(
                results, ballot_list, voters, receipts, election_id,
                mode=mode, verification=verification,
            )
            if args.out is not None:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(report)
                print(json.dumps({
                    "report": args.out,
                    "election_id": election_id,
                    "total": verification["total"],
                    "counted": verification["counts"]["counted"],
                    "found_not_counted": verification["counts"]["found_not_counted"],
                    "not_found": verification["counts"]["not_found"],
                    "duplicates": verification["duplicates"],
                    "valid": verification["valid"] and archive_valid,
                }, indent=2))
            else:
                print(report)
            return 0 if verification["valid"] and archive_valid else 1
        elif args.command == "export-csv":
            if args.archive is not None:
                if args.results is not None or args.ballots is not None or args.voters is not None:
                    raise ValueError("export-csv takes either --archive or --results/--ballots/--voters, not both")
                with open(args.archive, encoding="utf-8") as handle:
                    archive = json.load(handle)
                verification = verify_archive(archive, election_id=args.election_id)
                results = archive["election"]
                ballot_list = archive["ballots"]
                election_id = verification["election_id"]
                mode = verification["mode"]
                archive_note = (
                    "Note: this export was built from an archive, so the "
                    "phantom-vote check (every ballot from a registered "
                    "voter) could not run — archives carry commitments, "
                    "not nullifier secrets. Run `audit-results` with the "
                    "voter set for the full check."
                )
            else:
                archive_note = None
                if args.results is None or args.ballots is None or args.voters is None:
                    raise ValueError("export-csv needs --results, --ballots and --voters, or --archive")
                if args.election_id is None:
                    raise ValueError("export-csv needs --election-id without --archive")
                with open(args.results, encoding="utf-8") as handle:
                    results = json.load(handle)
                with open(args.ballots, encoding="utf-8") as handle:
                    ballot_list = json.load(handle)["ballots"]
                voters = load_voter_set(args.voters)
                election_id = args.election_id
                mode = args.mode
                verification = audit_results(results, ballot_list, voters, election_id, mode=mode)
            _write_csv_export(
                results, ballot_list, election_id, mode, verification, args.out_dir,
                note=archive_note,
            )
            return 0 if verification["valid"] else 1
        elif args.command == "ballot-chain":
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            print(_hex(compute_ballot_chain(ballot_list, args.election_id, mode=args.mode)))
        elif args.command == "verify":
            siblings = [_parse_hex(p.strip()) for p in args.proof.split(",") if p.strip()]
            valid = verify_proof(_parse_hex(args.root), _parse_hex(args.leaf), siblings)
            print("valid" if valid else "INVALID")
            return 0 if valid else 1
        elif args.command == "receipt":
            nullifier = compute_nullifier(_parse_u256(args.nullifier_secret), args.election_id)
            print(_hex(compute_receipt(nullifier, args.choice, args.election_id)))
        elif args.command == "check-receipt":
            with open(args.ballots, encoding="utf-8") as handle:
                ballot_list = json.load(handle)["ballots"]
            wanted = _parse_hex(args.receipt)
            found = any(receipt_for_ballot(b, args.election_id, mode=args.mode) == wanted for b in ballot_list)
            print("counted" if found else "NOT FOUND")
            return 0 if found else 1
        elif args.command == "pack-ranking":
            ranking = [int(part.strip()) for part in args.ranking.split(",") if part.strip()]
            print(pack_ranking(ranking))
        elif args.command == "simulate-election":
            result = simulate_election(
                args.voters, args.choices, seed=args.seed,
                election_id=args.election_id, turnout=args.turnout, quorum=args.quorum,
                mode=args.mode,
            )
            save_voter_set(args.voters_out, result["voters"])
            with open(args.ballots_out, "w", encoding="utf-8") as handle:
                json.dump({"ballots": result["ballots"]}, handle, indent=2)
                handle.write("\n")
            summary = {
                "election_id": result["election_id"],
                "mode": result["mode"],
                "voter_root": result["voter_root"],
                "voters": len(result["voters"]),
                "ballots_cast": len(result["ballots"]),
                "tallies": result["tallies"],
                "total_votes": result["total_votes"],
                "winning_choice": result["winning_choice"],
                "quorum": result["quorum"],
                "quorum_met": result["quorum_met"],
                "ballot_chain_head": result["ballot_chain_head"],
                "audit_valid": result["audit"]["valid"],
                "audit_checks": result["audit"]["checks"],
            }
            if "irv" in result:
                summary["irv_winner"] = result["irv"]["winner"]
                summary["irv_rounds"] = result["irv"]["rounds"]
                summary["irv_round_counts"] = result["irv"]["round_counts"]
            print(json.dumps(summary, indent=2))
            return 0 if result["audit"]["valid"] else 1
        elif args.command == "plan-election":
            voters = load_voter_set(args.voters)
            choices = [c.strip() for c in args.choices.split(",")]
            result = plan_election(
                voters, args.title, choices, mode=args.mode,
                start=args.start, end=args.end,
                registration_deadline=args.registration_deadline,
                verifier=args.verifier,
            )
            print(json.dumps(result, indent=2))
            return 0
    except (ValueError, IndexError, FileNotFoundError, json.JSONDecodeError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
