"""Unit tests for tools/voter_tool.py.

Known-answer vectors come from the on-chain values: the commitment /
nullifier / root vectors are the same fixed secrets used by
test/ZkVoting.t.sol (verified with `cast keccak` and a Foundry run),
so these tests pin the Python tool to the contracts.

Run: python3 -m pytest tools/test_voter_tool.py -q
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from voter_tool import (  # noqa: E402
    SCALAR_FIELD,
    audit_ballots,
    audit_results,
    build_archive,
    build_ballot_csv,
    build_compare,
    build_digest,
    build_receipt_report,
    build_receipts_report,
    build_report,
    build_results_csv,
    build_timeline,
    ballot_vote_data,
    bind_choice_weight,
    bind_choice_delegate,
    compare_elections,
    compute_attestation_hash,
    compute_ballot_chain,
    compute_ballot_chain_genesis,
    compute_ballot_chain_step,
    compute_commitment,
    compute_irv,
    compute_receipt,
    compute_nullifier,
    compute_stats,
    compute_weighted_leaf,
    digest_elections,
    generate_voter_set,
    keccak256,
    load_voter_set,
    merkle_proof,
    merkle_root,
    pack_ranking,
    plan_election,
    receipt_for_ballot,
    save_voter_set,
    simulate_election,
    summarize_election,
    timeline_events,
    top_winners,
    unpack_ranking,
    verify_archive,
    verify_proof,
    verify_receipt,
    verify_receipts,
    voter_commitments,
    voter_weighted_leaves,
)

# Fixed secrets from test/ZkVoting.t.sol's setUp.
SECRETS = [(0xA11CE, 0xB001), (0xB0B5, 0xB002), (0xCAFE, 0xB003)]
COMMITMENTS = [
    bytes.fromhex("6ea304d6a32f6c5aa6ecd3992a3222eed50c246383d57f3cb9ea039f5ce3ef10"),
    bytes.fromhex("c311ff32ef9c6d1a5428e993b4a1bebd3e6be3f68df6e0e66d04fb734ab79932"),
    bytes.fromhex("b74b002f9bfa03b3e22fa4b898516901e45ace9d3d7b2def7bd18c5aebe9156e"),
]
NULLIFIERS_ELECTION_1 = [
    bytes.fromhex("a516d19abb3711d728d77f24f37d8634df285a31ac676f7e744ca9a00f222660"),
    bytes.fromhex("3a1c5baca2e9b3fbe15bb68b51caa324fbb5458688c2aaeb5efe8c86bf856dfd"),
    bytes.fromhex("5c26c8450e42b4729904ca67437e6acd73a6ee64a73758346171c3e7f66f927d"),
]
ROOT_3 = bytes.fromhex("94d55511e2cd01446dc134fc93c756e30ad45ca03e67b29b32fbcc9b5f5ae229")

#: Attestation hash of the audit fixture (election 1, single mode,
#: seed-42 root, tallies [2, 1], total 3, winner 0, quorum 0) — pinned
#: on-chain in test/OffchainTooling.t.sol.
ATTESTATION_HASH_1 = "0x3dbe767f42eafa8befd816f71d9a0cb160a771596ccc712551ee6cc6fc2d3846"

#: Ballot-chain head of the audit fixture (election 1, seed-42
#: voters, three ballots for choices 0, 1, 0 in cast order) — pinned
#: on-chain in test/OffchainTooling.t.sol.
CHAIN_HEAD_1 = "0xb25a2bdd689f94d1343ef7b15b821789847799664e7474b2ff534b6177d15e9e"

#: Genesis head of election 1's ballot chain — pinned on-chain in
#: test/OffchainTooling.t.sol (via the debug run that caught the
#: offset-64 layout).
CHAIN_GENESIS_1 = "0x2f88709a067dc413a12f51a391a58921d88f447f70eaa3064e126a432cb0b171"


def test_keccak256_vectors():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    # keccak256 is NOT NIST SHA-3: same input, different digest.
    import hashlib

    assert keccak256(b"abc") != hashlib.sha3_256(b"abc").digest()


def test_commitment_matches_on_chain_values():
    for (secret, nullifier_secret), expected in zip(SECRETS, COMMITMENTS):
        assert compute_commitment(secret, nullifier_secret) == expected


def test_nullifier_matches_on_chain_values():
    for (_, nullifier_secret), expected in zip(SECRETS, NULLIFIERS_ELECTION_1):
        assert compute_nullifier(nullifier_secret, 1) == expected
    # Same identity, different election -> different nullifier (unlinkable).
    assert compute_nullifier(0xB001, 2).hex() == "0382992a758d752a2bc1f2168168d2d48b5f6de063f50996fd1597e181b085e1"
    assert compute_nullifier(0xB001, 2) != compute_nullifier(0xB001, 1)


def test_merkle_root_matches_on_chain_value():
    assert merkle_root(COMMITMENTS) == ROOT_3
    assert merkle_root([]) == bytes(32)
    assert merkle_root([COMMITMENTS[0]]) == COMMITMENTS[0]


def test_merkle_proofs_verify_and_tampering_fails():
    for i, leaf in enumerate(COMMITMENTS):
        proof = merkle_proof(COMMITMENTS, i)
        assert verify_proof(ROOT_3, leaf, proof)
        tampered = list(proof)
        tampered[0] = bytes(32)
        assert not verify_proof(ROOT_3, leaf, tampered)
    with pytest.raises(IndexError):
        merkle_proof(COMMITMENTS, 3)


def test_voter_set_generation_is_reproducible_and_round_trips(tmp_path):
    first = generate_voter_set(5, seed=42)
    assert generate_voter_set(5, seed=42) == first
    assert generate_voter_set(5, seed=43) != first
    path = tmp_path / "voters.json"
    save_voter_set(str(path), first)
    assert load_voter_set(str(path)) == first
    assert merkle_root(voter_commitments(first)) == merkle_root(voter_commitments(load_voter_set(str(path))))


def test_load_voter_set_rejects_mismatched_commitment(tmp_path):
    voters = generate_voter_set(2, seed=1)
    voters[0]["commitment"] = "0x" + "00" * 32
    path = tmp_path / "bad.json"
    save_voter_set(str(path), voters)
    with pytest.raises(ValueError, match="does not match"):
        load_voter_set(str(path))


def test_audit_ballots_clean_tally_and_tie_goes_to_earliest():
    result = audit_ballots(
        [
            {"nullifier": "0xaa", "choice": 0},
            {"nullifier": "0xbb", "choice": 1},
            {"nullifier": "0xcc", "choice": 0},
        ],
        2,
    )
    assert result == {
        "tallies": [2, 1],
        "total_votes": 3,
        "winning_choice": 0,
        "duplicate_nullifiers": [],
        "invalid_choices": [],
        "invalid_weights": [],
        "valid": True,
    }
    tie = audit_ballots([{"nullifier": "0xaa", "choice": 0}, {"nullifier": "0xbb", "choice": 1}], 2)
    assert tie["winning_choice"] == 0


def test_audit_ballots_flags_duplicates_and_bad_choices():
    result = audit_ballots(
        [
            {"nullifier": "0xaa", "choice": 0},
            {"nullifier": "0xaa", "choice": 1},
            {"nullifier": "0xdd", "choice": 5},
        ],
        2,
    )
    assert result["valid"] is False
    assert result["duplicate_nullifiers"] == ["0xaa"]
    assert result["invalid_choices"] == [5]


def _run_cli(*args, cwd):
    return subprocess.run(
        [sys.executable, "tools/voter_tool.py", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_end_to_end(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "voters.json"
    gen = _run_cli("gen-identities", "--count", "4", "--seed", "9", "--out", str(voters_file), cwd=repo)
    assert gen.returncode == 0, gen.stderr
    root = _run_cli("root", "--voters", str(voters_file), cwd=repo)
    assert root.returncode == 0, root.stderr
    assert root.stdout.strip().startswith("0x") and len(root.stdout.strip()) == 66
    proof = _run_cli("proof", "--voters", str(voters_file), "--index", "2", cwd=repo)
    assert proof.returncode == 0, proof.stderr
    proof_data = json.loads(proof.stdout)
    verify = _run_cli(
        "verify", "--root", root.stdout.strip(), "--leaf", proof_data["leaf"],
        "--proof", ",".join(proof_data["proof"]), cwd=repo,
    )
    assert verify.returncode == 0 and verify.stdout.strip() == "valid"
    bad = _run_cli(
        "verify", "--root", root.stdout.strip(), "--leaf", proof_data["leaf"],
        "--proof", "0x" + "00" * 32, cwd=repo,
    )
    assert bad.returncode == 1 and bad.stdout.strip() == "INVALID"


def _audit_fixture(election_id=1):
    """A valid (results, ballots, voters) triple: 5 seed-42 voters, 3 ballots."""
    voters = generate_voter_set(5, seed=42)
    ballots = [
        {"nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), election_id).hex(), "choice": c}
        for i, c in [(0, 0), (1, 1), (2, 0)]
    ]
    results = {
        "election_id": election_id,
        "title": "Best Mars Rover",
        "choices": ["Red Rover", "Blue Rover"],
        "voter_root": "0x" + merkle_root(voter_commitments(voters)).hex(),
        "tallies": [2, 1],
        "total_votes": 3,
        "winning_choice": 0,
        "finalized": True,
        "cancelled": False,
    }
    return results, ballots, voters


def test_audit_results_valid_election_passes():
    results, ballots, voters = _audit_fixture()
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["valid"] is True
    assert all(report["checks"].values())
    assert report["recomputed"]["tallies"] == [2, 1]
    assert report["unknown_nullifiers"] == []


def test_audit_results_tampered_tally_fails():
    results, ballots, voters = _audit_fixture()
    results["tallies"] = [1, 2]
    results["winning_choice"] = 1
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["valid"] is False
    assert report["checks"]["tallies_match"] is False
    assert report["checks"]["winner_matches"] is False
    # The voter-set checks still pass: only the export disagrees.
    assert report["checks"]["voter_root_matches"] is True
    assert report["checks"]["all_ballots_from_registered_voters"] is True


def test_audit_results_duplicate_nullifier_fails():
    results, ballots, voters = _audit_fixture()
    ballots.append(dict(ballots[0]))
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["valid"] is False
    assert report["checks"]["no_duplicate_nullifiers"] is False
    assert report["checks"]["total_matches"] is False


def test_audit_results_phantom_ballot_fails():
    # A ballot whose nullifier comes from an identity outside the voter
    # set: the tally still adds up, but the vote is not from a voter.
    results, ballots, voters = _audit_fixture()
    outsider = generate_voter_set(1, seed=99)[0]
    phantom = {
        "nullifier": "0x" + compute_nullifier(int(outsider["nullifier_secret"], 16), 1).hex(),
        "choice": 0,
    }
    ballots = [ballots[0], ballots[1], phantom]
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["valid"] is False
    assert report["checks"]["all_ballots_from_registered_voters"] is False
    assert report["unknown_nullifiers"] == [phantom["nullifier"]]


def test_audit_results_wrong_root_fails():
    results, ballots, voters = _audit_fixture()
    other_voters = generate_voter_set(5, seed=43)
    results["voter_root"] = "0x" + merkle_root(voter_commitments(other_voters)).hex()
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["valid"] is False
    assert report["checks"]["voter_root_matches"] is False


def test_audit_results_unfinalized_or_cancelled_fails():
    results, ballots, voters = _audit_fixture()
    results["finalized"] = False
    assert audit_results(results, ballots, voters, election_id=1)["checks"]["finalized"] is False
    results["finalized"] = True
    results["cancelled"] = True
    assert audit_results(results, ballots, voters, election_id=1)["checks"]["finalized"] is False


def test_cli_audit_results_valid_and_tampered(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, ballots, voters = _audit_fixture()
    results_file = tmp_path / "results.json"
    ballots_file = tmp_path / "ballots.json"
    voters_file = tmp_path / "voters.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_file), voters)
    args = [
        "audit-results", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1",
    ]
    good = _run_cli(*args, cwd=repo)
    assert good.returncode == 0, good.stderr
    assert json.loads(good.stdout)["valid"] is True
    results["tallies"] = [0, 3]
    results_file.write_text(json.dumps(results), encoding="utf-8")
    bad = _run_cli(*args, cwd=repo)
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["valid"] is False


def test_receipt_vectors_pinned_to_on_chain_export():
    # Receipts for the seed-42 fixture voters in election 1, pinned live
    # against the ballots test/ExportResults.t.sol wrote (choices 0, 1).
    fixture = Path(__file__).resolve().parent / "fixtures" / "voter-set.json"
    voters = load_voter_set(str(fixture))
    nullifier0 = compute_nullifier(int(voters[0]["nullifier_secret"], 16), 1)
    assert compute_receipt(nullifier0, 0, 1).hex() == (
        "31e23fac3cf5e09f9026a04be7c020e907720da5592e894a8e6070486751eaa8"
    )
    nullifier1 = compute_nullifier(int(voters[1]["nullifier_secret"], 16), 1)
    assert compute_receipt(nullifier1, 1, 1).hex() == (
        "d0c3e6fe62688828fafa345e0e253ff12caeaf02a907f449924552c35a8cceea"
    )
    # Same identity, different choice or election: a different receipt.
    assert compute_receipt(nullifier0, 1, 1) != compute_receipt(nullifier0, 0, 1)
    assert compute_receipt(nullifier0, 0, 2) != compute_receipt(nullifier0, 0, 1)


def test_receipt_for_ballot_matches_compute_receipt():
    _, ballots, _ = _audit_fixture()
    for ballot in ballots:
        assert receipt_for_ballot(ballot, 1) == compute_receipt(
            bytes.fromhex(ballot["nullifier"][2:]), ballot["choice"], 1
        )


def test_cli_receipt_and_check_receipt(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    _, ballots, voters = _audit_fixture()
    ballots_file = tmp_path / "ballots.json"
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    receipt = _run_cli(
        "receipt", "--nullifier-secret", voters[0]["nullifier_secret"],
        "--election-id", "1", "--choice", "0", cwd=repo,
    )
    assert receipt.returncode == 0, receipt.stderr
    assert receipt.stdout.strip().startswith("0x") and len(receipt.stdout.strip()) == 66
    counted = _run_cli(
        "check-receipt", "--receipt", receipt.stdout.strip(),
        "--ballots", str(ballots_file), "--election-id", "1", cwd=repo,
    )
    assert counted.returncode == 0 and counted.stdout.strip() == "counted"
    missing = _run_cli(
        "check-receipt", "--receipt", "0x" + "00" * 32,
        "--ballots", str(ballots_file), "--election-id", "1", cwd=repo,
    )
    assert missing.returncode == 1 and missing.stdout.strip() == "NOT FOUND"


def test_simulate_election_is_deterministic():
    first = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8)
    second = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8)
    assert first == second
    # A different seed changes the voters and the ballots.
    other = simulate_election(10, 3, seed=8, election_id=1, turnout=0.8)
    assert other["voter_root"] != first["voter_root"]
    assert other["ballots"] != first["ballots"]


def test_simulate_election_turnout_bounds():
    none = simulate_election(5, 2, seed=3, election_id=1, turnout=0.0)
    assert none["ballots"] == []
    assert none["tallies"] == [0, 0]
    assert none["total_votes"] == 0
    assert none["audit"]["valid"] is True
    all_voted = simulate_election(5, 2, seed=3, election_id=1, turnout=1.0)
    assert len(all_voted["ballots"]) == 5
    assert all_voted["total_votes"] == 5
    assert all_voted["audit"]["valid"] is True


def test_simulate_election_audit_passes_and_receipts_check():
    result = simulate_election(12, 3, seed=42, election_id=2, turnout=0.75)
    assert result["audit"]["valid"] is True
    assert all(result["audit"]["checks"].values())
    # Tallies recompute from the ballots, and every receipt in the
    # result matches the ballot it was computed from.
    recomputed = audit_ballots(result["ballots"], 3)
    assert recomputed["tallies"] == result["tallies"]
    assert recomputed["total_votes"] == result["total_votes"]
    assert recomputed["winning_choice"] == result["winning_choice"]
    assert len(result["receipts"]) == len(result["ballots"])
    for index, receipt in result["receipts"].items():
        ballot = next(
            b for b in result["ballots"]
            if b["nullifier"] == "0x" + compute_nullifier(
                int(result["voters"][index]["nullifier_secret"], 16), 2
            ).hex()
        )
        assert receipt_for_ballot(ballot, 2).hex() == receipt[2:]
    # The root is the Merkle root of the generated voter set.
    assert result["voter_root"] == "0x" + merkle_root(
        voter_commitments(result["voters"])
    ).hex()


def test_simulate_election_rejects_bad_args():
    with pytest.raises(ValueError):
        simulate_election(0, 2, seed=1)
    with pytest.raises(ValueError):
        simulate_election(5, 1, seed=1)
    with pytest.raises(ValueError):
        simulate_election(5, 2, seed=1, turnout=1.5)
    with pytest.raises(ValueError):
        simulate_election(5, 2, seed=1, turnout=-0.1)
    with pytest.raises(ValueError):
        simulate_election(5, 2, seed=1, quorum=-1)


def test_simulate_election_quorum_met_and_missed():
    met = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8, quorum=8)
    assert met["total_votes"] == 8
    assert met["quorum"] == 8
    assert met["quorum_met"] is True
    assert met["audit"]["valid"] is True
    assert met["audit"]["checks"]["quorum_met"] is True
    # Same turnout, higher bar: the audit fails on quorum alone.
    missed = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8, quorum=9)
    assert missed["total_votes"] == 8
    assert missed["quorum_met"] is False
    assert missed["audit"]["valid"] is False
    assert missed["audit"]["checks"]["quorum_met"] is False
    assert all(v for k, v in missed["audit"]["checks"].items() if k != "quorum_met")


def test_audit_results_quorum_check():
    results, ballots, voters = _audit_fixture()
    # The fixture has 3 ballots; a quorum of 3 passes, 4 fails.
    results["quorum"] = 3
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["quorum_met"] is True
    assert report["valid"] is True
    results["quorum"] = 4
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["quorum_met"] is False
    assert report["valid"] is False


def test_audit_results_without_quorum_skips_quorum_check():
    results, ballots, voters = _audit_fixture()
    assert "quorum" not in results
    report = audit_results(results, ballots, voters, election_id=1)
    assert "quorum_met" not in report["checks"]
    assert report["valid"] is True


def test_compute_stats_turnout_and_leader():
    results, ballots, voters = _audit_fixture()
    results["registered_voters"] = 5
    stats = compute_stats(results, ballots, voters, election_id=1)
    assert stats["ballots_cast"] == 3
    assert stats["registered_voters"] == 5
    assert stats["turnout_bps"] == 6000
    assert stats["turnout_pct"] == 60.0
    assert stats["tallies"] == [2, 1]
    # Shares round down per choice, so they need not sum to 10000.
    assert stats["shares"] == [
        {"choice": 0, "name": "Red Rover", "votes": 2, "share_bps": 6666},
        {"choice": 1, "name": "Blue Rover", "votes": 1, "share_bps": 3333},
    ]
    assert stats["leader"] == 0
    assert stats["leader_votes"] == 2
    assert stats["runner_up_votes"] == 1
    assert stats["margin"] == 1
    assert stats["quorum_met"] is True
    assert stats["valid_ballots"] is True


def test_compute_stats_without_declared_count_uses_voter_set():
    results, ballots, voters = _audit_fixture()
    stats = compute_stats(results, ballots, voters, election_id=1)
    assert stats["registered_voters"] == 5
    assert stats["declared_registered_voters"] is None
    assert stats["turnout_bps"] == 6000


def test_compute_stats_empty_election():
    results, ballots, voters = _audit_fixture()
    stats = compute_stats({**results, "tallies": [0, 0], "total_votes": 0}, [], voters, election_id=1)
    assert stats["ballots_cast"] == 0
    assert stats["turnout_bps"] == 0
    assert stats["leader"] == 0
    assert stats["leader_votes"] == 0
    assert stats["runner_up_votes"] == 0
    assert stats["margin"] == 0
    assert stats["shares"][0]["share_bps"] == 0


def test_compute_stats_tie_has_zero_margin():
    results, ballots, voters = _audit_fixture()
    tied = [
        {"nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), 1).hex(), "choice": c}
        for i, c in [(0, 0), (1, 1)]
    ]
    stats = compute_stats({**results, "tallies": [1, 1], "total_votes": 2}, tied, voters, election_id=1)
    assert stats["ballots_cast"] == 2
    assert stats["leader"] == 0
    assert stats["leader_votes"] == 1
    assert stats["runner_up_votes"] == 1
    assert stats["margin"] == 0


def test_compute_stats_overruns_on_understated_count():
    results, ballots, voters = _audit_fixture()
    results["registered_voters"] = 1
    stats = compute_stats(results, ballots, voters, election_id=1)
    assert stats["turnout_bps"] == 30000


def test_audit_results_registered_voters_check():
    results, ballots, voters = _audit_fixture()
    results["registered_voters"] = 5
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["registered_voters_match"] is True
    assert report["valid"] is True
    results["registered_voters"] = 4
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["registered_voters_match"] is False
    assert report["valid"] is False


def test_audit_results_without_registered_voters_skips_check():
    results, ballots, voters = _audit_fixture()
    assert "registered_voters" not in results
    report = audit_results(results, ballots, voters, election_id=1)
    assert "registered_voters_match" not in report["checks"]
    assert report["valid"] is True


def test_cli_stats(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, ballots, voters = _audit_fixture()
    results["registered_voters"] = 5
    results_file = tmp_path / "results.json"
    ballots_file = tmp_path / "ballots.json"
    voters_file = tmp_path / "voters.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_file), voters)
    run = _run_cli(
        "stats", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    stats = json.loads(run.stdout)
    assert stats["turnout_bps"] == 6000
    assert stats["leader"] == 0
    assert stats["margin"] == 1


def _top_winners_fixture(election_id=2):
    """Approval fixture: 5 seed-42 voters, 3 ballots, tallies 2/1/2."""
    voters = generate_voter_set(5, seed=42)
    ballots = [
        {"nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), election_id).hex(), "choice": c}
        for i, c in [(0, 5), (1, 6), (2, 1)]
    ]
    results = {
        "election_id": election_id,
        "title": "Best Mars Rover",
        "choices": ["Red Rover", "Blue Rover", "Green Rover"],
        "voter_root": "0x" + merkle_root(voter_commitments(voters)).hex(),
        "tallies": [2, 1, 2],
        "total_votes": 3,
        "winning_choice": 0,
        "finalized": True,
        "cancelled": False,
        "mode": 1,
    }
    return results, ballots, voters


def test_top_winners_ranks_approval_tallies():
    results, ballots, voters = _top_winners_fixture()
    ranked = top_winners(results, ballots, voters, election_id=2, k=2, mode="approval")
    assert ranked["seats"] == 2
    assert ranked["winners"] == [
        {"choice": 0, "name": "Red Rover", "votes": 2},
        {"choice": 2, "name": "Green Rover", "votes": 2},
    ]
    assert ranked["cutoff_votes"] == 2
    assert ranked["next_votes"] == 1
    assert ranked["margin"] == 1
    assert ranked["tallies"] == [2, 1, 2]
    assert ranked["valid_ballots"] is True


def test_top_winners_full_ranking_has_no_next():
    results, ballots, voters = _top_winners_fixture()
    ranked = top_winners(results, ballots, voters, election_id=2, k=3, mode="approval")
    assert [w["choice"] for w in ranked["winners"]] == [0, 2, 1]
    assert ranked["next_votes"] is None
    assert ranked["margin"] is None


def test_top_winners_tie_at_cutoff_goes_earliest():
    results, ballots, voters = _top_winners_fixture()
    tied = [{**b, "choice": 7} for b in ballots]
    ranked = top_winners(results, tied, voters, election_id=2, k=2, mode="approval")
    assert [w["choice"] for w in ranked["winners"]] == [0, 1]
    assert ranked["cutoff_votes"] == 3
    assert ranked["margin"] == 0


def test_top_winners_ignores_tampered_export_tallies():
    results, ballots, voters = _top_winners_fixture()
    tampered = {**results, "tallies": [0, 5, 0], "winning_choice": 1}
    ranked = top_winners(tampered, ballots, voters, election_id=2, k=2, mode="approval")
    assert [w["choice"] for w in ranked["winners"]] == [0, 2]
    assert ranked["tallies"] == [2, 1, 2]


def test_top_winners_rejects_bad_seats():
    results, ballots, voters = _top_winners_fixture()
    with pytest.raises(ValueError, match="seats must be between 1 and 3"):
        top_winners(results, ballots, voters, election_id=2, k=0, mode="approval")
    with pytest.raises(ValueError, match="seats must be between 1 and 3"):
        top_winners(results, ballots, voters, election_id=2, k=4, mode="approval")


def test_top_winners_export_mode_wins_over_argument():
    # The export says approval (mode 1); the caller's "single"
    # default must not reinterpret the bitmasks as choices.
    results, ballots, voters = _top_winners_fixture()
    ranked = top_winners(results, ballots, voters, election_id=2, k=2)
    assert ranked["mode"] == "approval"
    assert ranked["tallies"] == [2, 1, 2]


def test_cli_top_winners(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, ballots, voters = _top_winners_fixture()
    results_file = tmp_path / "results.json"
    ballots_file = tmp_path / "ballots.json"
    voters_file = tmp_path / "voters.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_file), voters)
    run = _run_cli(
        "top-winners", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "2", "--seats", "2", cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    ranked = json.loads(run.stdout)
    assert [w["choice"] for w in ranked["winners"]] == [0, 2]
    assert ranked["cutoff_votes"] == 2
    assert ranked["margin"] == 1


def test_compute_attestation_hash_matches_on_chain():
    voters = generate_voter_set(5, seed=42)
    root = merkle_root(voter_commitments(voters))
    hashed = compute_attestation_hash(1, "single", root, [2, 1], 3, 0, 0)
    assert "0x" + hashed.hex() == ATTESTATION_HASH_1
    # Mode by name and by enum value hash identically.
    assert compute_attestation_hash(1, 0, root, [2, 1], 3, 0, 0) == hashed
    # Any field change changes the hash: mode, quorum, tallies.
    assert compute_attestation_hash(1, "approval", root, [2, 1], 3, 0, 0) != hashed
    assert compute_attestation_hash(1, "single", root, [2, 1], 3, 0, 2) != hashed
    assert compute_attestation_hash(1, "single", root, [1, 2], 3, 1, 0) != hashed


def test_compute_attestation_hash_rejects_bad_inputs():
    voters = generate_voter_set(5, seed=42)
    root = merkle_root(voter_commitments(voters))
    with pytest.raises(ValueError):
        compute_attestation_hash(1, "single", b"\x00" * 31, [2, 1], 3, 0, 0)
    with pytest.raises(ValueError):
        compute_attestation_hash(1, "plurality", root, [2, 1], 3, 0, 0)
    with pytest.raises(ValueError):
        compute_attestation_hash(1, "single", root, [-1, 4], 3, 0, 0)


def test_audit_results_attestation_check():
    results, ballots, voters = _audit_fixture()
    results["mode"] = 0
    results["quorum"] = 0
    results["attestation"] = ATTESTATION_HASH_1
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["attestation_matches"] is True
    assert report["valid"] is True
    # A tampered anchor fails the check even though the tallies add up.
    results["attestation"] = "0x" + "00" * 31 + "01"
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["attestation_matches"] is False
    assert report["valid"] is False
    # A tampered tally fails both its own check and the attestation:
    # the anchor was computed over the real result.
    results["attestation"] = ATTESTATION_HASH_1
    results["tallies"] = [1, 2]
    results["winning_choice"] = 1
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["tallies_match"] is False
    assert report["checks"]["attestation_matches"] is False
    assert report["valid"] is False


def test_audit_results_without_attestation_skips_check():
    results, ballots, voters = _audit_fixture()
    assert "attestation" not in results
    report = audit_results(results, ballots, voters, election_id=1)
    assert "attestation_matches" not in report["checks"]
    assert report["valid"] is True
    # The zero hash (not yet attested) also skips the check.
    results["attestation"] = "0x" + "00" * 32
    report = audit_results(results, ballots, voters, election_id=1)
    assert "attestation_matches" not in report["checks"]
    assert report["valid"] is True


def test_ballot_chain_genesis_matches_on_chain():
    assert "0x" + compute_ballot_chain_genesis(1).hex() == CHAIN_GENESIS_1
    # The genesis binds the election id: a different election starts
    # from a different head, so chains can never collide.
    assert compute_ballot_chain_genesis(2) != compute_ballot_chain_genesis(1)
    # An empty ballot list chains to the genesis — the head of an
    # election with no ballots yet.
    assert compute_ballot_chain([], 1) == compute_ballot_chain_genesis(1)
    with pytest.raises(ValueError):
        compute_ballot_chain_genesis(-1)


def test_ballot_chain_head_matches_on_chain():
    _, ballots, _ = _audit_fixture()
    assert "0x" + compute_ballot_chain(ballots, 1).hex() == CHAIN_HEAD_1
    # One step at a time reaches the same head as the fold.
    head = compute_ballot_chain_genesis(1)
    for ballot, choice in zip(ballots, [0, 1, 0]):
        head = compute_ballot_chain_step(
            head, bytes.fromhex(ballot["nullifier"][2:]), choice
        )
    assert "0x" + head.hex() == CHAIN_HEAD_1


def test_ballot_chain_commits_to_order_and_content():
    _, ballots, _ = _audit_fixture()
    head = compute_ballot_chain(ballots, 1)
    # Reordering the same ballots changes the head.
    assert compute_ballot_chain(list(reversed(ballots)), 1) != head
    # Altering one ballot's choice changes the head.
    altered = [dict(b) for b in ballots]
    altered[1] = dict(altered[1], choice=0)
    assert compute_ballot_chain(altered, 1) != head
    # Dropping a ballot changes the head.
    assert compute_ballot_chain(ballots[:2], 1) != head
    # A ballot from another election (different nullifier) changes it.
    foreign = [dict(b) for b in ballots]
    foreign[0] = dict(
        foreign[0],
        nullifier="0x" + compute_nullifier(0xB001, 2).hex(),
    )
    assert compute_ballot_chain(foreign, 1) != head


def test_ballot_vote_data_per_mode():
    single = {"nullifier": "0x" + "00" * 32, "choice": 1}
    assert ballot_vote_data(single, "single") == 1
    approval = {"nullifier": "0x" + "00" * 32, "choice": 5}
    assert ballot_vote_data(approval, "approval") == 5
    ranked = {"nullifier": "0x" + "00" * 32, "choice": [1, 2, 0]}
    assert ballot_vote_data(ranked, "ranked") == 33
    # A ranked ballot collected from BallotCast carries the packed
    # value already; it passes through unchanged.
    packed = {"nullifier": "0x" + "00" * 32, "choice": 33}
    assert ballot_vote_data(packed, "ranked") == 33
    weighted = {"nullifier": "0x" + "00" * 32, "choice": 0, "weight": 3}
    assert ballot_vote_data(weighted, "weighted") == bind_choice_weight(0, 3)
    with pytest.raises(ValueError):
        ballot_vote_data({"nullifier": "0x" + "00" * 32, "choice": 0}, "weighted")
    with pytest.raises(ValueError):
        ballot_vote_data({"nullifier": "0x" + "00" * 32, "choice": [0, 0, 1]}, "ranked")


def test_audit_results_ballot_chain_check():
    results, ballots, voters = _audit_fixture()
    results["mode"] = 0
    results["ballot_chain_head"] = CHAIN_HEAD_1
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["ballot_chain_matches"] is True
    assert report["valid"] is True
    # A reordered ballot list fails the chain check even though the
    # tallies still add up — the chain commits to cast order.
    report = audit_results(results, list(reversed(ballots)), voters, election_id=1)
    assert report["checks"]["tallies_match"] is True
    assert report["checks"]["ballot_chain_matches"] is False
    assert report["valid"] is False
    # A dropped ballot fails the chain check (and the tally check).
    report = audit_results(results, ballots[:2], voters, election_id=1)
    assert report["checks"]["ballot_chain_matches"] is False
    assert report["valid"] is False
    # A tampered head fails the check.
    results["ballot_chain_head"] = "0x" + "00" * 31 + "01"
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["checks"]["ballot_chain_matches"] is False
    assert report["valid"] is False


def test_audit_results_without_ballot_chain_head_skips_check():
    results, ballots, voters = _audit_fixture()
    assert "ballot_chain_head" not in results
    report = audit_results(results, ballots, voters, election_id=1)
    assert "ballot_chain_matches" not in report["checks"]
    assert report["valid"] is True
    # The zero head (an election with no ballots yet, or an export
    # written before the chain existed) also skips the check.
    results["ballot_chain_head"] = "0x" + "00" * 32
    report = audit_results(results, ballots, voters, election_id=1)
    assert "ballot_chain_matches" not in report["checks"]
    assert report["valid"] is True


def test_cli_ballot_chain(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    _, ballots, _ = _audit_fixture()
    ballots_file = tmp_path / "ballots.json"
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    run = _run_cli("ballot-chain", "--ballots", str(ballots_file), "--election-id", "1", cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == CHAIN_HEAD_1
    # Reordering the file reorders the chain, so the head changes.
    ballots_file.write_text(json.dumps({"ballots": list(reversed(ballots))}), encoding="utf-8")
    reordered = _run_cli("ballot-chain", "--ballots", str(ballots_file), "--election-id", "1", cwd=repo)
    assert reordered.returncode == 0, reordered.stderr
    assert reordered.stdout.strip() != CHAIN_HEAD_1


def test_simulate_election_ballot_chain_head_audited():
    result = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8, mode="single")
    assert result["ballot_chain_head"] == "0x" + compute_ballot_chain(
        result["ballots"], 1, "single"
    ).hex()
    assert result["audit"]["checks"]["ballot_chain_matches"] is True
    assert result["audit"]["valid"] is True


def test_audit_results_export_mode_governs():
    # The export's mode is the on-chain truth: passing the wrong
    # --mode cannot override it.
    results, ballots, voters = _audit_fixture()
    results["mode"] = 0
    report = audit_results(results, ballots, voters, election_id=1, mode="approval")
    assert report["valid"] is True
    # But an export whose mode disagrees with its ballots fails:
    # single-choice ballots do not recompute as approval tallies.
    results["mode"] = 1
    report = audit_results(results, ballots, voters, election_id=1)
    assert report["valid"] is False


def test_cli_attestation_hash(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, _, _ = _audit_fixture()
    results["mode"] = 0
    results["quorum"] = 0
    results_file = tmp_path / "results.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    run = _run_cli("attestation-hash", "--results", str(results_file), cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == ATTESTATION_HASH_1
    # Tampering the export changes the hash the tool computes.
    results["tallies"] = [1, 2]
    results_file.write_text(json.dumps(results), encoding="utf-8")
    tampered = _run_cli("attestation-hash", "--results", str(results_file), cwd=repo)
    assert tampered.returncode == 0, tampered.stderr
    assert tampered.stdout.strip() != ATTESTATION_HASH_1


def test_cli_simulate_election_writes_files_and_prints_summary(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    run = _run_cli(
        "simulate-election", "--voters", "10", "--choices", "3", "--seed", "7",
        "--election-id", "1", "--turnout", "0.8",
        "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["audit_valid"] is True
    assert summary["ballots_cast"] == 8
    assert summary["total_votes"] == 8
    assert sum(summary["tallies"]) == 8
    voters = load_voter_set(str(voters_file))
    assert len(voters) == 10
    ballots = json.loads(ballots_file.read_text(encoding="utf-8"))["ballots"]
    assert len(ballots) == 8
    # The written files audit cleanly through the audit command.
    audit = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", cwd=repo,
    )
    assert audit.returncode == 0, audit.stderr
    assert json.loads(audit.stdout)["valid"] is True


def test_cli_simulate_election_quorum_exit_code(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    base = [
        "simulate-election", "--voters", "10", "--choices", "3", "--seed", "7",
        "--election-id", "1", "--turnout", "0.8",
        "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
    ]
    # 8 of 10 vote: a quorum of 8 passes, a quorum of 9 fails the audit.
    met = _run_cli(*base, "--quorum", "8", cwd=repo)
    assert met.returncode == 0, met.stderr
    summary = json.loads(met.stdout)
    assert summary["quorum"] == 8
    assert summary["quorum_met"] is True
    assert summary["audit_valid"] is True
    missed = _run_cli(*base, "--quorum", "9", cwd=repo)
    assert missed.returncode == 1, missed.stderr
    summary = json.loads(missed.stdout)
    assert summary["quorum"] == 9
    assert summary["quorum_met"] is False
    assert summary["audit_valid"] is False
    assert summary["audit_checks"]["quorum_met"] is False


def test_audit_ballots_approval_tallies_bits_and_counts_ballots():
    result = audit_ballots(
        [
            {"nullifier": "0xaa", "choice": 0b101},
            {"nullifier": "0xbb", "choice": 0b011},
            {"nullifier": "0xcc", "choice": 0b001},
        ],
        3,
        mode="approval",
    )
    assert result == {
        "tallies": [3, 1, 1],
        "total_votes": 3,
        "winning_choice": 0,
        "duplicate_nullifiers": [],
        "invalid_choices": [],
        "invalid_weights": [],
        "valid": True,
    }
    # Tallies sum to more than the ballot count in approval mode.
    assert sum(result["tallies"]) == 5


def test_audit_ballots_approval_flags_empty_and_out_of_range_masks():
    result = audit_ballots(
        [
            {"nullifier": "0xaa", "choice": 0},
            {"nullifier": "0xbb", "choice": 0b1000},
            {"nullifier": "0xcc", "choice": 0b010},
        ],
        3,
        mode="approval",
    )
    assert result["valid"] is False
    assert result["invalid_choices"] == [0, 8]
    assert result["tallies"] == [0, 1, 0]
    assert result["total_votes"] == 1
    with pytest.raises(ValueError, match="mode must be"):
        audit_ballots([{"nullifier": "0xaa", "choice": 1}], 2, mode="bogus")


def test_simulate_election_approval_mode_audits_and_counts_ballots():
    result = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8, mode="approval")
    assert result["mode"] == "approval"
    assert result["audit"]["valid"] is True
    assert all(result["audit"]["checks"].values())
    assert result["total_votes"] == 8
    # Every ballot is a non-empty bitmask within the choice count.
    assert all(1 <= b["choice"] < (1 << 3) for b in result["ballots"])
    # Tallies recompute from the bitmasks, and total counts ballots.
    recomputed = audit_ballots(result["ballots"], 3, mode="approval")
    assert recomputed["tallies"] == result["tallies"]
    assert recomputed["total_votes"] == result["total_votes"]
    assert sum(recomputed["tallies"]) >= result["total_votes"]


def test_audit_results_approval_mode_passes_and_wrong_mode_fails():
    voters = generate_voter_set(5, seed=42)
    ballots = [
        {"nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), 1).hex(), "choice": c}
        for i, c in [(0, 0b101), (1, 0b011), (2, 0b001)]
    ]
    results = {
        "election_id": 1,
        "title": "Approval fixture",
        "choices": ["A", "B", "C"],
        "voter_root": "0x" + merkle_root(voter_commitments(voters)).hex(),
        "tallies": [3, 1, 1],
        "total_votes": 3,
        "winning_choice": 0,
        "finalized": True,
        "cancelled": False,
    }
    report = audit_results(results, ballots, voters, election_id=1, mode="approval")
    assert report["valid"] is True
    # The same ballots audited as single-choice do not recompute:
    # bitmask 5 is out of range for 3 choices.
    wrong = audit_results(results, ballots, voters, election_id=1, mode="single")
    assert wrong["valid"] is False
    assert wrong["checks"]["no_invalid_choices"] is False


def test_cli_simulate_election_approval_mode(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    run = _run_cli(
        "simulate-election", "--voters", "10", "--choices", "3", "--seed", "7",
        "--election-id", "1", "--turnout", "0.8", "--mode", "approval",
        "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["mode"] == "approval"
    assert summary["audit_valid"] is True
    assert summary["ballots_cast"] == 8
    assert summary["total_votes"] == 8
    assert sum(summary["tallies"]) >= 8
    # The written ballots audit cleanly only in approval mode.
    ballots = json.loads(ballots_file.read_text(encoding="utf-8"))["ballots"]
    approval = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", "--mode", "approval", cwd=repo,
    )
    assert approval.returncode == 0, approval.stderr
    assert json.loads(approval.stdout)["valid"] is True
    single = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", cwd=repo,
    )
    assert single.returncode == 1
    assert json.loads(single.stdout)["valid"] is False


def test_pack_ranking_matches_contract_packing():
    # [2,0,1] -> 2 | 0<<4 | 1<<8 = 258, the value ZkVoting emits in BallotCast.
    assert pack_ranking([2, 0, 1]) == 258
    assert pack_ranking([0, 1, 2]) == 0x210
    assert pack_ranking([1, 0]) == 0x01
    with pytest.raises(ValueError, match="permutation"):
        pack_ranking([0, 0, 1])
    with pytest.raises(ValueError, match="permutation"):
        pack_ranking([0, 1, 3])
    with pytest.raises(ValueError, match="2-16"):
        pack_ranking([0])


def test_audit_ballots_ranked_scores_borda():
    result = audit_ballots(
        [
            {"nullifier": "0xaa", "choice": [2, 0, 1]},
            {"nullifier": "0xbb", "choice": [0, 1, 2]},
            {"nullifier": "0xcc", "choice": [1, 2, 0]},
        ],
        3,
        mode="ranked",
    )
    # [2,0,1]: G2 R1 B0; [0,1,2]: R2 B1 G0; [1,2,0]: B2 G1 R0 — a 3-3-3 tie.
    assert result == {
        "tallies": [3, 3, 3],
        "total_votes": 3,
        "winning_choice": 0,
        "duplicate_nullifiers": [],
        "invalid_choices": [],
        "invalid_weights": [],
        "valid": True,
    }
    # Each 3-choice ballot hands out 2 + 1 + 0 = 3 Borda points.
    assert sum(result["tallies"]) == 3 * 3


def test_audit_ballots_ranked_flags_bad_rankings():
    result = audit_ballots(
        [
            {"nullifier": "0xaa", "choice": [0, 1]},
            {"nullifier": "0xbb", "choice": [0, 0, 1]},
            {"nullifier": "0xcc", "choice": [0, 1, 3]},
            {"nullifier": "0xdd", "choice": [2, 0, 1]},
        ],
        3,
        mode="ranked",
    )
    assert result["valid"] is False
    assert result["invalid_choices"] == [[0, 1], [0, 0, 1], [0, 1, 3]]
    assert result["tallies"] == [1, 0, 2]
    assert result["total_votes"] == 1


def test_simulate_election_ranked_mode_audits_and_counts_ballots():
    result = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8, mode="ranked")
    assert result["mode"] == "ranked"
    assert result["audit"]["valid"] is True
    assert all(result["audit"]["checks"].values())
    assert result["total_votes"] == 8
    # Every ballot is a full ranking of the 3 choices.
    assert all(sorted(b["choice"]) == [0, 1, 2] for b in result["ballots"])
    # Tallies recompute as Borda scores; each ballot hands out 3 points.
    recomputed = audit_ballots(result["ballots"], 3, mode="ranked")
    assert recomputed["tallies"] == result["tallies"]
    assert recomputed["total_votes"] == result["total_votes"]
    assert sum(recomputed["tallies"]) == 8 * 3
    # Receipts are computed from the packed ranking.
    for index, receipt in result["receipts"].items():
        ballot = result["ballots"][[b["nullifier"] for b in result["ballots"]].index(
            "0x" + compute_nullifier(int(result["voters"][index]["nullifier_secret"], 16), 1).hex()
        )]
        assert receipt == "0x" + compute_receipt(
            bytes.fromhex(ballot["nullifier"][2:]), pack_ranking(ballot["choice"]), 1
        ).hex()


def test_audit_results_ranked_mode_passes_and_wrong_mode_fails():
    voters = generate_voter_set(5, seed=42)
    ballots = [
        {"nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), 1).hex(), "choice": c}
        for i, c in [(0, [2, 0, 1]), (1, [0, 1, 2]), (2, [1, 2, 0])]
    ]
    results = {
        "election_id": 1,
        "title": "Ranked fixture",
        "choices": ["A", "B", "C"],
        "voter_root": "0x" + merkle_root(voter_commitments(voters)).hex(),
        "tallies": [3, 3, 3],
        "total_votes": 3,
        "winning_choice": 0,
        "finalized": True,
        "cancelled": False,
    }
    report = audit_results(results, ballots, voters, election_id=1, mode="ranked")
    assert report["valid"] is True
    # The same ballots audited as single-choice do not recompute:
    # a ranking list is not a valid single choice.
    wrong = audit_results(results, ballots, voters, election_id=1, mode="single")
    assert wrong["valid"] is False
    assert wrong["checks"]["no_invalid_choices"] is False


def test_receipt_for_ballot_ranked_uses_packed_ranking():
    ballot = {"nullifier": "0x" + NULLIFIERS_ELECTION_1[0].hex(), "choice": [2, 0, 1]}
    expected = compute_receipt(NULLIFIERS_ELECTION_1[0], 258, 1)
    assert receipt_for_ballot(ballot, 1, mode="ranked") == expected


def test_cli_simulate_election_ranked_mode(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    run = _run_cli(
        "simulate-election", "--voters", "10", "--choices", "3", "--seed", "7",
        "--election-id", "1", "--turnout", "0.8", "--mode", "ranked",
        "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["mode"] == "ranked"
    assert summary["audit_valid"] is True
    assert summary["ballots_cast"] == 8
    assert summary["total_votes"] == 8
    assert sum(summary["tallies"]) == 8 * 3
    # The written ballots audit cleanly only in ranked mode.
    ballots = json.loads(ballots_file.read_text(encoding="utf-8"))["ballots"]
    ranked = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", "--mode", "ranked", cwd=repo,
    )
    assert ranked.returncode == 0, ranked.stderr
    assert json.loads(ranked.stdout)["valid"] is True
    single = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", cwd=repo,
    )
    assert single.returncode == 1
    assert json.loads(single.stdout)["valid"] is False
    # pack-ranking prints the same packed value the contract emits.
    packed = _run_cli("pack-ranking", "--ranking", "2,0,1", cwd=repo)
    assert packed.returncode == 0, packed.stderr
    assert packed.stdout.strip() == "258"


def test_cli_check_receipt_ranked_mode(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    run = _run_cli(
        "simulate-election", "--voters", "5", "--choices", "3", "--seed", "7",
        "--election-id", "1", "--turnout", "1.0", "--mode", "ranked",
        "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    voters = json.loads(voters_file.read_text(encoding="utf-8"))
    ballots = json.loads(ballots_file.read_text(encoding="utf-8"))["ballots"]
    first = ballots[0]
    receipt = "0x" + compute_receipt(
        bytes.fromhex(first["nullifier"][2:]), pack_ranking(first["choice"]), 1
    ).hex()
    found = _run_cli(
        "check-receipt", "--receipt", receipt, "--ballots", str(ballots_file),
        "--election-id", "1", "--mode", "ranked", cwd=repo,
    )
    assert found.returncode == 0, found.stderr
    assert found.stdout.strip() == "counted"
    # The same receipt errors without --mode ranked: the list choice
    # is a ranking, not a single choice, so no receipt can be computed.
    missing = _run_cli(
        "check-receipt", "--receipt", receipt, "--ballots", str(ballots_file),
        "--election-id", "1", cwd=repo,
    )
    assert missing.returncode == 2
    assert "ranked" in missing.stderr


# ---------------------------------------------------------------------------
# Weighted voting
# ---------------------------------------------------------------------------

# Pinned vectors from the on-chain values: the weighted leaf for the
# first fixed identity at weight 3, and the bound (choice, weight)
# inputs — the same values test/WeightedVoting.t.sol asserts on-chain.
WEIGHTED_LEAF_1_W3 = bytes.fromhex("c17b516d6661df21ef9e0521f683be497e2abbcefaadd05915ae32aef316acbe")
BOUND_0_W3 = 2577630772108221013586040361252492008018693695147191812427360132165073972990
BOUND_1_W2 = 17856212038068422348937662473302114032147350344021172871924595963388108456668


def test_weighted_leaf_matches_on_chain_value():
    assert compute_weighted_leaf(COMMITMENTS[0], 3) == WEIGHTED_LEAF_1_W3
    # The leaf differs from the bare commitment and from other weights.
    assert compute_weighted_leaf(COMMITMENTS[0], 3) != COMMITMENTS[0]
    assert compute_weighted_leaf(COMMITMENTS[0], 4) != WEIGHTED_LEAF_1_W3
    assert compute_weighted_leaf(COMMITMENTS[1], 3) != WEIGHTED_LEAF_1_W3
    with pytest.raises(ValueError, match="weight must be"):
        compute_weighted_leaf(COMMITMENTS[0], 0)


def test_bind_choice_weight_vectors_and_field_bound():
    assert bind_choice_weight(0, 3) == BOUND_0_W3
    assert bind_choice_weight(1, 2) == BOUND_1_W2
    # The bound value is always a valid scalar-field element.
    assert bind_choice_weight(0, 3) < SCALAR_FIELD
    assert bind_choice_weight(1, 2) < SCALAR_FIELD
    # Same choice, different weight binds a different input.
    assert bind_choice_weight(0, 3) != bind_choice_weight(0, 2)
    with pytest.raises(ValueError, match="weight must be"):
        bind_choice_weight(0, 0)


def test_bind_choice_delegate_vectors_and_field_bound():
    # Recomputed from the primitives (keccak of abi.encode(choice,
    # commitment), reduced mod the scalar field) — the same layout
    # ZkVoting._bindChoiceDelegate uses, so this pins the Python
    # mirror to the contract without calling the function itself.
    expected_0 = (
        int.from_bytes(
            keccak256((0).to_bytes(32, "big") + COMMITMENTS[0]), "big"
        ) % SCALAR_FIELD
    )
    assert bind_choice_delegate(0, COMMITMENTS[0]) == expected_0
    # The bound value is always a valid scalar-field element.
    assert bind_choice_delegate(0, COMMITMENTS[0]) < SCALAR_FIELD
    assert bind_choice_delegate(1, COMMITMENTS[1]) < SCALAR_FIELD
    # Same choice, different delegate binds a different input; same
    # delegate, different choice too.
    assert bind_choice_delegate(0, COMMITMENTS[0]) != bind_choice_delegate(0, COMMITMENTS[1])
    assert bind_choice_delegate(0, COMMITMENTS[0]) != bind_choice_delegate(1, COMMITMENTS[0])
    with pytest.raises(ValueError, match="choice must be"):
        bind_choice_delegate(-1, COMMITMENTS[0])
    with pytest.raises(ValueError, match="32 bytes"):
        bind_choice_delegate(0, COMMITMENTS[0][:16])


def test_cli_bind_choice_delegate(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    out = _run_cli(
        "bind-choice-delegate", "--choice", "0",
        "--delegate-commitment", "0x" + COMMITMENTS[0].hex(), cwd=repo,
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == str(bind_choice_delegate(0, COMMITMENTS[0]))


def test_generate_voter_set_weights():
    voters = generate_voter_set(3, seed=42, weights=[3, 2, 1])
    assert [v["weight"] for v in voters] == [3, 2, 1]
    assert generate_voter_set(3, seed=42, weights=[3, 2, 1]) == voters
    assert generate_voter_set(3, seed=42, weights="random") == generate_voter_set(3, seed=42, weights="random")
    random_weights = [v["weight"] for v in generate_voter_set(5, seed=7, weights="random")]
    assert all(1 <= w <= 5 for w in random_weights)
    # Without weights the voters carry none, and weighted leaves refuse.
    plain = generate_voter_set(2, seed=1)
    assert all("weight" not in v for v in plain)
    with pytest.raises(ValueError, match="no positive weight"):
        voter_weighted_leaves(plain)
    with pytest.raises(ValueError, match="need 3 weights"):
        generate_voter_set(3, seed=42, weights=[1, 2])
    with pytest.raises(ValueError, match="positive integers"):
        generate_voter_set(2, seed=42, weights=[1, 0])
    # Weights round-trip through the file format, and the leaves are
    # built from each voter's own commitment + weight.
    voters = generate_voter_set(3, seed=42, weights=[3, 2, 1])
    leaves = voter_weighted_leaves(voters)
    for voter, leaf in zip(voters, leaves):
        assert leaf == compute_weighted_leaf(
            bytes.fromhex(voter["commitment"][2:]), voter["weight"]
        )
    assert merkle_root(leaves) != merkle_root(voter_commitments(voters))


def test_audit_ballots_weighted_sums_weights_and_counts_ballots():
    ballots = [
        {"nullifier": "0xaa", "choice": 0, "weight": 3},
        {"nullifier": "0xbb", "choice": 1, "weight": 2},
        {"nullifier": "0xcc", "choice": 0, "weight": 1},
    ]
    result = audit_ballots(ballots, 3, mode="weighted")
    assert result["tallies"] == [4, 2, 0]
    assert result["total_votes"] == 3
    assert result["winning_choice"] == 0
    assert result["valid"] is True
    # Tallies sum to the total weight cast, not the ballot count.
    assert sum(result["tallies"]) == 6


def test_audit_ballots_weighted_flags_missing_and_zero_weights():
    ballots = [
        {"nullifier": "0xaa", "choice": 0, "weight": 3},
        {"nullifier": "0xbb", "choice": 0},  # no weight
        {"nullifier": "0xcc", "choice": 1, "weight": 0},  # zero weight
        {"nullifier": "0xdd", "choice": 9, "weight": 2},  # bad choice
    ]
    result = audit_ballots(ballots, 3, mode="weighted")
    assert result["tallies"] == [3, 0, 0]
    assert result["total_votes"] == 1
    assert result["invalid_weights"] == [None, 0]
    assert result["invalid_choices"] == [9]
    assert result["valid"] is False


def test_simulate_election_weighted_mode_audits_and_counts_ballots():
    result = simulate_election(10, 3, seed=7, election_id=1, turnout=0.8, mode="weighted")
    assert result["mode"] == "weighted"
    assert result["audit"]["valid"] is True
    assert all(result["audit"]["checks"].values())
    assert result["total_votes"] == 8
    # Every ballot carries its voter's weight (1-5, seeded).
    assert all(1 <= b["weight"] <= 5 for b in result["ballots"])
    assert all("weight" in v for v in result["voters"])
    # Tallies recompute as weighted sums; total counts ballots.
    recomputed = audit_ballots(result["ballots"], 3, mode="weighted")
    assert recomputed["tallies"] == result["tallies"]
    assert recomputed["total_votes"] == result["total_votes"]
    assert sum(recomputed["tallies"]) == sum(b["weight"] for b in result["ballots"])
    # Receipts are computed from the bound (choice, weight) value.
    for index, receipt in result["receipts"].items():
        ballot = result["ballots"][[b["nullifier"] for b in result["ballots"]].index(
            "0x" + compute_nullifier(int(result["voters"][index]["nullifier_secret"], 16), 1).hex()
        )]
        assert receipt == "0x" + compute_receipt(
            bytes.fromhex(ballot["nullifier"][2:]),
            bind_choice_weight(ballot["choice"], ballot["weight"]),
            1,
        ).hex()


def test_audit_results_weighted_mode_passes_and_wrong_mode_fails():
    voters = generate_voter_set(5, seed=42, weights=[3, 2, 1, 2, 1])
    ballots = [
        {
            "nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), 1).hex(),
            "choice": c,
            "weight": voters[i]["weight"],
        }
        for i, c in [(0, 0), (1, 1), (2, 0)]
    ]
    results = {
        "election_id": 1,
        "title": "Weighted fixture",
        "choices": ["A", "B", "C"],
        "voter_root": "0x" + merkle_root(voter_weighted_leaves(voters)).hex(),
        "tallies": [4, 2, 0],
        "total_votes": 3,
        "winning_choice": 0,
        "finalized": True,
        "cancelled": False,
    }
    report = audit_results(results, ballots, voters, election_id=1, mode="weighted")
    assert report["valid"] is True
    # The same ballots audited as single-choice do not recompute:
    # the weighted tallies are not one-vote-per-ballot sums.
    wrong = audit_results(results, ballots, voters, election_id=1, mode="single")
    assert wrong["valid"] is False
    assert wrong["checks"]["tallies_match"] is False
    assert wrong["checks"]["voter_root_matches"] is False


def test_receipt_for_ballot_weighted_uses_bound_value():
    ballot = {"nullifier": "0x" + NULLIFIERS_ELECTION_1[0].hex(), "choice": 0, "weight": 3}
    expected = compute_receipt(NULLIFIERS_ELECTION_1[0], BOUND_0_W3, 1)
    assert receipt_for_ballot(ballot, 1, mode="weighted") == expected
    with pytest.raises(ValueError, match="needs a 'weight'"):
        receipt_for_ballot({"nullifier": "0x" + NULLIFIERS_ELECTION_1[0].hex(), "choice": 0}, 1, mode="weighted")


def test_cli_simulate_election_weighted_mode(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    run = _run_cli(
        "simulate-election", "--voters", "10", "--choices", "3", "--seed", "7",
        "--election-id", "1", "--turnout", "0.8", "--mode", "weighted",
        "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["mode"] == "weighted"
    assert summary["audit_valid"] is True
    assert summary["ballots_cast"] == 8
    assert summary["total_votes"] == 8
    assert sum(summary["tallies"]) >= 8
    # The written ballots audit cleanly only in weighted mode.
    ballots = json.loads(ballots_file.read_text(encoding="utf-8"))["ballots"]
    assert all("weight" in b for b in ballots)
    weighted = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", "--mode", "weighted", cwd=repo,
    )
    assert weighted.returncode == 0, weighted.stderr
    assert json.loads(weighted.stdout)["valid"] is True
    # Audited as single-choice the same ballots are "valid" (each choice
    # is in range) but the tallies are wrong: one vote per ballot
    # instead of one per unit of weight — the mode must match the
    # election, or the audit answers a different question.
    single = _run_cli(
        "audit", "--ballots", str(ballots_file), "--choices", "3", cwd=repo,
    )
    assert single.returncode == 0, single.stderr
    single_result = json.loads(single.stdout)
    assert single_result["valid"] is True
    assert sum(single_result["tallies"]) == 8
    assert sum(single_result["tallies"]) != sum(summary["tallies"])


# ---------------------------------------------------------------------------
# Election planning
# ---------------------------------------------------------------------------

FIXED_NOW = 1_700_000_000


def test_plan_election_single_root_matches_fixture():
    voters = generate_voter_set(5, seed=42)
    plan = plan_election(
        voters, "Best Mars Rover", ["Red Rover", "Blue Rover"],
        start=FIXED_NOW + 3600, end=FIXED_NOW + 90000, now=FIXED_NOW,
    )
    assert plan["mode"] == "single"
    assert plan["voter_root"] == "0x" + merkle_root(voter_commitments(voters)).hex()
    assert plan["voters"] == 5
    assert plan["voting_start"] == FIXED_NOW + 3600
    assert plan["voting_end"] == FIXED_NOW + 90000
    assert plan["registration_deadline"] == FIXED_NOW + 3600
    assert plan["verifier"] is None
    assert "forge script script/CreateElection.s.sol" in plan["forge_command"]
    assert "VOTER_ROOT='0x" in plan["forge_command"]
    assert "TITLE='Best Mars Rover'" in plan["forge_command"]


def test_plan_election_weighted_root_uses_weighted_leaves():
    voters = generate_voter_set(5, seed=42, weights=[3, 2, 1, 2, 1])
    plan = plan_election(
        voters, "Best Mars Rover", ["Red Rover", "Blue Rover"], mode="weighted",
        start=FIXED_NOW + 3600, end=FIXED_NOW + 90000, now=FIXED_NOW,
    )
    assert plan["mode"] == "weighted"
    assert plan["voter_root"] == "0x" + merkle_root(voter_weighted_leaves(voters)).hex()
    assert plan["voter_root"] != "0x" + merkle_root(voter_commitments(voters)).hex()
    assert "MODE='weighted'" in plan["forge_command"]


def test_plan_election_relative_times_and_deadline():
    voters = generate_voter_set(3, seed=1)
    plan = plan_election(
        voters, "T", ["A", "B"], start="+1h", end="+25h",
        registration_deadline="+30m", now=FIXED_NOW,
    )
    assert plan["voting_start"] == FIXED_NOW + 3600
    assert plan["voting_end"] == FIXED_NOW + 90000
    assert plan["registration_deadline"] == FIXED_NOW + 1800


def test_plan_election_rejects_bad_inputs():
    voters = generate_voter_set(3, seed=1)
    with pytest.raises(ValueError, match="mode must be"):
        plan_election(voters, "T", ["A", "B"], mode="bogus", now=FIXED_NOW)
    with pytest.raises(ValueError, match="2-16 choices"):
        plan_election(voters, "T", ["A"], now=FIXED_NOW)
    with pytest.raises(ValueError, match="non-empty"):
        plan_election(voters, "T", ["A", " "], now=FIXED_NOW)
    with pytest.raises(ValueError, match="must not be empty"):
        plan_election(voters, " ", ["A", "B"], now=FIXED_NOW)
    with pytest.raises(ValueError, match="after the voting start"):
        plan_election(
            voters, "T", ["A", "B"], start="+1h", end="+25h",
            registration_deadline="+2h", now=FIXED_NOW,
        )
    with pytest.raises(ValueError, match="must be before voting end"):
        plan_election(voters, "T", ["A", "B"], start="+25h", end="+1h", now=FIXED_NOW)
    with pytest.raises(ValueError, match="in the past"):
        plan_election(
            voters, "T", ["A", "B"], start=FIXED_NOW - 7200, end=FIXED_NOW - 3600, now=FIXED_NOW,
        )
    with pytest.raises(ValueError, match="unix timestamp or"):
        plan_election(voters, "T", ["A", "B"], start="-1h", end="+1h", now=FIXED_NOW)
    with pytest.raises(ValueError, match="0x address"):
        plan_election(voters, "T", ["A", "B"], verifier="not-an-address", now=FIXED_NOW)
    # A weighted plan over a weightless set raises instead of building
    # a root over bare commitments.
    with pytest.raises(ValueError, match="no positive weight"):
        plan_election(voters, "T", ["A", "B"], mode="weighted", now=FIXED_NOW)


def test_cli_plan_election_writes_plan_and_forge_command(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "voters.json"
    voters = generate_voter_set(5, seed=42)
    save_voter_set(str(voters_file), voters)
    run = _run_cli(
        "plan-election", "--voters", str(voters_file), "--title", "Best Mars Rover",
        "--choices", "Red Rover,Blue Rover", "--start", "+1h", "--end", "+25h",
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    plan = json.loads(run.stdout)
    assert plan["title"] == "Best Mars Rover"
    assert plan["choices"] == ["Red Rover", "Blue Rover"]
    assert plan["voter_root"] == "0x" + merkle_root(voter_commitments(voters)).hex()
    assert plan["voting_end"] > plan["voting_start"]
    assert "forge script script/CreateElection.s.sol" in plan["forge_command"]


def _ranked_ballots(rankings):
    return [{"nullifier": "0x%02x" % (i + 1), "choice": list(ranking)} for i, ranking in enumerate(rankings)]


def test_pack_unpack_ranking_round_trips():
    for ranking in ([0, 1, 2], [2, 0, 1], [1, 2, 0], [3, 2, 1, 0]):
        assert unpack_ranking(pack_ranking(ranking), len(ranking)) == ranking
    assert pack_ranking([2, 0, 1]) == 258
    assert unpack_ranking(258, 3) == [2, 0, 1]
    with pytest.raises(ValueError, match="not a permutation"):
        unpack_ranking(0, 3)  # [0, 0, 0]
    with pytest.raises(ValueError, match="does not fit"):
        unpack_ranking(1 << 12, 3)  # a 4th nibble for 3 choices


def test_compute_irv_majority_first_round():
    ballots = _ranked_ballots([[0, 1, 2], [0, 2, 1], [1, 0, 2]])
    result = compute_irv(ballots, 3)
    assert result == {"winner": 0, "rounds": 1, "round_counts": [[2, 1, 0]]}


def test_compute_irv_elimination_and_tie_break():
    # One first-preference vote each: no majority, and the tie for
    # lowest is broken by eliminating the highest-index choice
    # (Green, 2); its ballot flows to Red, who wins 2-1 in round 2.
    ballots = _ranked_ballots([[0, 1, 2], [1, 2, 0], [2, 0, 1]])
    result = compute_irv(ballots, 3)
    assert result["winner"] == 0
    assert result["rounds"] == 2
    assert result["round_counts"] == [[1, 1, 1], [2, 1, 0]]


def test_compute_irv_disagrees_with_borda():
    # Red > Blue > Green x2, Blue > Green > Red x2, Green > Red > Blue x1.
    # Borda gives Blue 6 points (the finalized winner); IRV eliminates
    # Green in round 1 and Red wins 3-2 in round 2.
    ballots = _ranked_ballots([[0, 1, 2], [0, 1, 2], [1, 2, 0], [1, 2, 0], [2, 0, 1]])
    assert audit_ballots(ballots, 3, mode="ranked")["winning_choice"] == 1
    result = compute_irv(ballots, 3)
    assert result["winner"] == 0
    assert result["rounds"] == 2
    assert result["round_counts"] == [[2, 2, 1], [3, 2, 0]]


def test_compute_irv_accepts_packed_ballots():
    listed = _ranked_ballots([[0, 1, 2], [0, 1, 2], [1, 2, 0], [1, 2, 0], [2, 0, 1]])
    packed = [
        {"nullifier": b["nullifier"], "choice": pack_ranking(b["choice"])} for b in listed
    ]
    assert compute_irv(packed, 3) == compute_irv(listed, 3)


def test_compute_irv_rejects_bad_input():
    with pytest.raises(ValueError, match="at least one ballot"):
        compute_irv([], 3)
    with pytest.raises(ValueError, match="at least 2 choices"):
        compute_irv(_ranked_ballots([[0, 1]]), 1)
    with pytest.raises(ValueError, match="not a permutation"):
        compute_irv(_ranked_ballots([[0, 0, 1]]), 3)
    with pytest.raises(ValueError, match="not a permutation"):
        compute_irv([{"nullifier": "0x01", "choice": 0}], 3)  # packed [0,0,0]
    with pytest.raises(ValueError, match="ranking list or a packed int"):
        compute_irv([{"nullifier": "0x01", "choice": "Red"}], 3)


def test_simulate_ranked_carries_irv_winner():
    result = simulate_election(10, 3, seed=7, election_id=1, turnout=1.0, mode="ranked")
    assert "irv" in result
    assert result["irv"] == compute_irv(result["ballots"], 3)
    assert result["irv"]["winner"] in (0, 1, 2)
    # Non-ranked simulations carry no IRV winner.
    assert "irv" not in simulate_election(10, 3, seed=7, election_id=1, mode="single")
    # A simulation with no ballots at all carries none either.
    assert "irv" not in simulate_election(5, 3, seed=3, election_id=1, turnout=0.0, mode="ranked")


def test_cli_irv_prints_winner_and_rounds(tmp_path):
    ballots_file = tmp_path / "ballots.json"
    ballots_file.write_text(
        json.dumps({"ballots": _ranked_ballots([[0, 1, 2], [0, 1, 2], [1, 2, 0], [1, 2, 0], [2, 0, 1]])}),
        encoding="utf-8",
    )
    run = _run_cli("irv", "--ballots", str(ballots_file), "--choices", "3", cwd=Path(__file__).resolve().parent.parent)
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["winner"] == 0
    assert result["rounds"] == 2
    assert result["round_counts"] == [[2, 2, 1], [3, 2, 0]]


def test_cli_simulate_ranked_prints_irv_winner(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    voters_file = tmp_path / "sim-voters.json"
    ballots_file = tmp_path / "sim-ballots.json"
    run = _run_cli(
        "simulate-election", "--voters", "10", "--choices", "3", "--seed", "7",
        "--mode", "ranked", "--voters-out", str(voters_file), "--ballots-out", str(ballots_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["irv_winner"] in (0, 1, 2)
    assert summary["irv_rounds"] >= 1
    assert len(summary["irv_round_counts"]) == summary["irv_rounds"]


# --- Election archives -----------------------------------------------------

def _archive_fixture(election_id=1):
    """A valid archive: the _audit_fixture triple plus the export fields
    ExportResults.s.sol writes (mode, quorum, registered voters,
    attestation, ballot-chain head)."""
    results, ballots, voters = _audit_fixture(election_id)
    root = bytes.fromhex(results["voter_root"][2:])
    results["mode"] = 0
    results["quorum"] = 2
    results["registered_voters"] = len(voters)
    results["attestation"] = "0x" + compute_attestation_hash(
        election_id, "single", root, results["tallies"],
        results["total_votes"], results["winning_choice"], results["quorum"],
    ).hex()
    results["ballot_chain_head"] = "0x" + compute_ballot_chain(ballots, election_id, "single").hex()
    return build_archive(results, ballots, voters, election_id)


def test_build_archive_round_trips_and_verifies():
    archive = _archive_fixture()
    assert archive["format"] == "zk-voting-archive/1"
    assert archive["manifest"].startswith("0x") and len(archive["manifest"]) == 66
    assert len(archive["commitments"]) == 5
    assert "weights" not in archive
    report = verify_archive(archive)
    assert report["valid"] is True
    assert all(report["checks"].values())
    assert report["checks"]["attestation_matches"] is True
    assert report["checks"]["ballot_chain_matches"] is True
    assert report["recomputed"]["tallies"] == [2, 1]


def test_build_archive_carries_no_secrets():
    _, _, voters = _audit_fixture()
    archive = _archive_fixture()
    dumped = json.dumps(archive)
    for voter in voters:
        assert voter["secret"] not in dumped
        assert voter["nullifier_secret"] not in dumped
    assert archive["commitments"] == [v["commitment"] for v in voters]


def test_build_archive_weighted_mode_carries_weights():
    simulated = simulate_election(6, 3, seed=5, election_id=3, mode="weighted")
    voters = simulated["voters"]
    root = bytes.fromhex(simulated["voter_root"][2:])
    results = {
        "election_id": 3,
        "title": "Weighted council",
        "choices": ["A", "B", "C"],
        "voter_root": simulated["voter_root"],
        "tallies": simulated["tallies"],
        "total_votes": simulated["total_votes"],
        "winning_choice": simulated["winning_choice"],
        "quorum": 0,
        "registered_voters": len(voters),
        "finalized": True,
        "cancelled": False,
        "mode": 3,
        "attestation": "0x" + compute_attestation_hash(
            3, "weighted", root, simulated["tallies"],
            simulated["total_votes"], simulated["winning_choice"], 0,
        ).hex(),
        "ballot_chain_head": simulated["ballot_chain_head"],
    }
    archive = build_archive(results, simulated["ballots"], voters, 3, mode="weighted")
    assert archive["weights"] == [v["weight"] for v in voters]
    report = verify_archive(archive)
    assert report["valid"] is True
    assert report["checks"]["voter_root_matches"] is True


def test_verify_archive_rejects_tampered_tally():
    archive = _archive_fixture()
    archive["election"]["tallies"] = [1, 2]
    archive["election"]["winning_choice"] = 1
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["tallies_match"] is False
    assert report["checks"]["winner_matches"] is False
    assert report["checks"]["manifest_matches"] is False


def test_verify_archive_rejects_tampered_ballot():
    archive = _archive_fixture()
    archive["ballots"][0]["choice"] = 1
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["tallies_match"] is False
    assert report["checks"]["ballot_chain_matches"] is False
    assert report["checks"]["manifest_matches"] is False


def test_verify_archive_rejects_dropped_ballot():
    archive = _archive_fixture()
    archive["ballots"].pop()
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["total_matches"] is False
    assert report["checks"]["ballot_chain_matches"] is False


def test_verify_archive_rejects_tampered_attestation():
    archive = _archive_fixture()
    archive["election"]["attestation"] = "0x" + "ab" * 32
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["attestation_matches"] is False
    assert report["checks"]["manifest_matches"] is False


def test_verify_archive_rejects_tampered_commitment():
    archive = _archive_fixture()
    archive["commitments"][0] = "0x" + "cd" * 32
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["voter_root_matches"] is False
    assert report["checks"]["manifest_matches"] is False


def test_verify_archive_rejects_tampered_manifest():
    archive = _archive_fixture()
    archive["manifest"] = "0x" + "ef" * 32
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["manifest_matches"] is False
    # Nothing else changed, so every other check still passes.
    assert report["checks"]["tallies_match"] is True
    assert report["checks"]["voter_root_matches"] is True


def test_verify_archive_skips_attestation_when_absent():
    results, ballots, voters = _audit_fixture()
    archive = build_archive(results, ballots, voters, 1)
    report = verify_archive(archive)
    assert report["valid"] is True
    assert "attestation_matches" not in report["checks"]
    assert "ballot_chain_matches" not in report["checks"]


def test_verify_archive_rejects_bad_format():
    archive = _archive_fixture()
    archive["format"] = "zk-voting-archive/99"
    report = verify_archive(archive)
    assert report["valid"] is False
    assert report["checks"]["format_matches"] is False


def test_build_archive_rejects_voter_without_commitment():
    results, ballots, voters = _audit_fixture()
    voters = [dict(v) for v in voters]
    del voters[0]["commitment"]
    with pytest.raises(ValueError):
        build_archive(results, ballots, voters, 1)


def test_cli_archive_and_verify_archive(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, ballots, voters = _audit_fixture()
    results["mode"] = 0
    results["quorum"] = 2
    results["registered_voters"] = len(voters)
    root = bytes.fromhex(results["voter_root"][2:])
    results["attestation"] = "0x" + compute_attestation_hash(
        1, "single", root, results["tallies"],
        results["total_votes"], results["winning_choice"], results["quorum"],
    ).hex()
    results["ballot_chain_head"] = "0x" + compute_ballot_chain(ballots, 1, "single").hex()
    results_file = tmp_path / "results.json"
    ballots_file = tmp_path / "ballots.json"
    voters_file = tmp_path / "voters.json"
    archive_file = tmp_path / "archive.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_file), voters)
    run = _run_cli(
        "archive", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", "--out", str(archive_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["ballots"] == 3 and summary["voters"] == 5
    dumped = archive_file.read_text(encoding="utf-8")
    for voter in voters:
        assert voter["secret"] not in dumped
        assert voter["nullifier_secret"] not in dumped
    run = _run_cli("verify-archive", "--archive", str(archive_file), cwd=repo)
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["valid"] is True


def test_cli_verify_archive_rejects_tampered_archive(tmp_path):
    archive = _archive_fixture()
    archive["election"]["total_votes"] = 99
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli(
        "verify-archive", "--archive", str(archive_file),
        cwd=Path(__file__).resolve().parent.parent,
    )
    assert run.returncode == 1
    report = json.loads(run.stdout)
    assert report["valid"] is False
    assert report["checks"]["total_matches"] is False


def test_archive_fixture_verifies():
    fixture = Path(__file__).resolve().parent / "fixtures" / "election-archive.example.json"
    archive = json.loads(fixture.read_text(encoding="utf-8"))
    report = verify_archive(archive)
    assert report["valid"] is True
    assert report["election_id"] == 7
    assert report["recomputed"]["total_votes"] == 4


# --- Election reports -------------------------------------------------------


def _simulated_results(simulated, title, election_id, mode_name, mode_value):
    """Export-shaped results dict for a simulated election."""
    return {
        "election_id": election_id,
        "title": title,
        "choices": ["A", "B", "C"][: len(simulated["tallies"])],
        "voter_root": simulated["voter_root"],
        "tallies": simulated["tallies"],
        "total_votes": simulated["total_votes"],
        "winning_choice": simulated["winning_choice"],
        "quorum": simulated.get("quorum", 0),
        "registered_voters": len(simulated["voters"]),
        "finalized": True,
        "cancelled": False,
        "mode": mode_value,
        "attestation": "0x" + compute_attestation_hash(
            election_id, mode_name, bytes.fromhex(simulated["voter_root"][2:]),
            simulated["tallies"], simulated["total_votes"],
            simulated["winning_choice"], simulated.get("quorum", 0),
        ).hex(),
        "ballot_chain_head": simulated["ballot_chain_head"],
    }


def test_build_report_valid_election():
    results, ballots, voters = _audit_fixture()
    report = build_report(results, ballots, voters, 1)
    assert report.startswith("# Election report: Best Mars Rover\n")
    assert "Election 1 · mode single · Finalized" in report
    assert "| Red Rover | 2 | 66.66% |" in report
    assert "| Blue Rover | 1 | 33.33% |" in report
    assert "Winner: **Red Rover** (choice 0) — 2 votes, margin 1 over the runner-up." in report
    assert "- Ballots cast: 3 of 5 registered voters (60.00% turnout)" in report
    assert "- Quorum: none set" in report
    assert "**Verdict: PASS — 8/8 checks passed.**" in report
    assert "| tallies_match | PASS |" in report


def test_build_report_tampered_export_reports_ballots_figures_and_fail():
    results, ballots, voters = _audit_fixture()
    results["tallies"] = [1, 2]
    results["winning_choice"] = 1
    report = build_report(results, ballots, voters, 1)
    # The table still shows the ballots' recomputed figures, not the export's.
    assert "| Red Rover | 2 | 66.66% |" in report
    assert "Winner: **Red Rover** (choice 0)" in report
    assert "| tallies_match | FAIL |" in report
    assert "| winner_matches | FAIL |" in report
    assert "**Verdict: FAIL" in report


def test_build_report_cancelled_and_unfinalized():
    results, ballots, voters = _audit_fixture()
    cancelled = dict(results, cancelled=True)
    assert "No winner: the election was cancelled." in build_report(cancelled, ballots, voters, 1)
    assert "Cancelled" in build_report(cancelled, ballots, voters, 1)
    live = dict(results, finalized=False)
    report = build_report(live, ballots, voters, 1)
    assert "Current leader: **Red Rover** (choice 0)" in report
    assert "not a final result" in report
    assert "| finalized | FAIL |" in report


def test_build_report_top_seats_and_quorum():
    simulated = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8, quorum=8)
    results = _simulated_results(simulated, "Council", 2, "single", 0)
    report = build_report(results, simulated["ballots"], simulated["voters"], 2, seats=2)
    assert "Top 2 choices:" in report
    assert "Cutoff:" in report
    assert "the margin for the last seat is" in report
    assert "- Quorum: 8 (met" in report
    assert "Attestation (anchored on-chain)" in report
    assert "Ballot chain head:" in report
    assert "**Verdict: PASS" in report


def test_build_report_ranked_mode_labels_borda_points():
    simulated = simulate_election(10, 3, seed=7, election_id=3, turnout=0.8, mode="ranked")
    results = _simulated_results(simulated, "Ranked council", 3, "ranked", 2)
    report = build_report(results, simulated["ballots"], simulated["voters"], 3)
    assert "| Choice | Borda points | Share |" in report
    assert "Borda points" in report
    assert "**Verdict: PASS" in report


def test_build_report_rejects_bad_seats_and_missing_voters():
    results, ballots, voters = _audit_fixture()
    with pytest.raises(ValueError):
        build_report(results, ballots, voters, 1, seats=0)
    with pytest.raises(ValueError):
        build_report(results, ballots, voters, 1, seats=3)
    with pytest.raises(ValueError):
        build_report(results, ballots, [], 1)
    with pytest.raises(ValueError):
        build_report(dict(results, choices=[]), ballots, voters, 1)


def test_build_report_escapes_pipe_in_choice_name():
    results, ballots, voters = _audit_fixture()
    results["choices"] = ["Red | Rover", "Blue Rover"]
    report = build_report(results, ballots, voters, 1)
    assert "| Red \\| Rover | 2 | 66.66% |" in report
    # The escaped pipe is still a "|" character: 4 cell boundaries + 1 escaped.
    rows = [line for line in report.splitlines() if line.startswith("| Red")]
    assert len(rows) == 1 and rows[0].count("|") == 5


def test_build_report_from_archive_marks_phantom_check_unavailable():
    archive = _archive_fixture()
    verification = verify_archive(archive)
    verification = {
        "checks": verification["checks"],
        "valid": verification["valid"],
        "note": "phantom-vote check could not run from an archive",
    }
    report = build_report(
        archive["election"], archive["ballots"], [], archive["election"]["election_id"],
        verification=verification,
    )
    assert "phantom-vote check could not run from an archive" in report
    assert "**Verdict: PASS" in report
    assert "- Ballots cast: 3 of 5 registered voters (60.00% turnout)" in report


def _write_report_fixture(tmp_path):
    """Write the _audit_fixture triple to files; return the paths."""
    results, ballots, voters = _audit_fixture()
    results_file = tmp_path / "results.json"
    ballots_file = tmp_path / "ballots.json"
    voters_file = tmp_path / "voters.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_file), voters)
    return results_file, ballots_file, voters_file


def test_cli_report_full_path_and_out_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_file, ballots_file, voters_file = _write_report_fixture(tmp_path)
    run = _run_cli(
        "report", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election report: Best Mars Rover")
    assert "**Verdict: PASS" in run.stdout
    out_file = tmp_path / "report.md"
    run = _run_cli(
        "report", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", "--out", str(out_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["valid"] is True
    assert out_file.read_text(encoding="utf-8").startswith("# Election report: Best Mars Rover")


def test_cli_report_tampered_export_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_file, ballots_file, voters_file = _write_report_fixture(tmp_path)
    results = json.loads(results_file.read_text(encoding="utf-8"))
    results["tallies"] = [1, 2]
    results_file.write_text(json.dumps(results), encoding="utf-8")
    run = _run_cli(
        "report", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 1
    assert "**Verdict: FAIL" in run.stdout
    assert "| Red Rover | 2 | 66.66% |" in run.stdout


def test_cli_report_archive_path(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive = _archive_fixture()
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli("report", "--archive", str(archive_file), "--election-id", "1", cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election report: Best Mars Rover")
    assert "phantom-vote check" in run.stdout
    assert "**Verdict: PASS" in run.stdout


def test_cli_report_rejects_mixed_or_missing_inputs(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_file, ballots_file, voters_file = _write_report_fixture(tmp_path)
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    run = _run_cli(
        "report", "--archive", str(archive_file), "--results", str(results_file),
        "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli("report", "--results", str(results_file), "--election-id", "1", cwd=repo)
    assert run.returncode == 2


# --- Election comparison ----------------------------------------------------


def _flipped_fixture(election_id=1):
    """The _audit_fixture triple with the winner flipped to Blue Rover."""
    results, ballots, voters = _audit_fixture(election_id)
    ballots = [
        {"nullifier": ballots[0]["nullifier"], "choice": 1},
        {"nullifier": ballots[1]["nullifier"], "choice": 0},
        {"nullifier": ballots[2]["nullifier"], "choice": 1},
    ]
    results = dict(results, tallies=[1, 2], total_votes=3, winning_choice=1)
    return results, ballots, voters


def test_summarize_election_valid():
    results, ballots, voters = _audit_fixture()
    summary = summarize_election(results, ballots, voters, 1)
    assert summary["title"] == "Best Mars Rover"
    assert summary["mode"] == "single"
    assert summary["status"] == "Finalized"
    assert summary["tallies"] == [2, 1]
    assert summary["leader_name"] == "Red Rover"
    assert summary["leader_votes"] == 2
    assert summary["margin"] == 1
    assert summary["ballots_cast"] == 3
    assert summary["registered_voters"] == 5
    assert summary["turnout_pct"] == 60.0
    assert summary["winner_text"] == "Red Rover"
    assert summary["verification_valid"] is True
    assert summary["verification_passed"] == summary["verification_total"] == 8
    assert summary["unit"] == "Votes"


def test_compare_same_election_matches():
    results, ballots, voters = _audit_fixture()
    summary = summarize_election(results, ballots, voters, 1)
    comparison = compare_elections(summary, summary)
    assert comparison["same_choices"] is True
    assert comparison["same_winner"] is True
    assert comparison["both_verified"] is True
    assert comparison["differences"] == []
    assert comparison["verdict"] == "MATCH"
    markdown = build_compare(summary, summary)
    assert markdown.startswith("# Election comparison: Best Mars Rover vs Best Mars Rover")
    assert "| Winner | Red Rover | Red Rover | yes |" in markdown
    assert "| Red Rover | 2 | 2 | +0 |" in markdown
    assert "| Blue Rover | 1 | 1 | +0 |" in markdown
    assert "**Verdict: MATCH.**" in markdown


def test_compare_different_winners_differs():
    results_a, ballots_a, voters = _audit_fixture()
    results_b, ballots_b, _ = _flipped_fixture(2)
    a = summarize_election(results_a, ballots_a, voters, 1)
    b = summarize_election(results_b, ballots_b, voters, 2)
    comparison = compare_elections(a, b)
    assert comparison["same_winner"] is False
    assert comparison["both_verified"] is True
    assert comparison["verdict"] == "DIFFER"
    assert "Winner" in comparison["differences"]
    markdown = build_compare(a, b)
    assert "| Winner | Red Rover | Blue Rover | no |" in markdown
    assert "| Red Rover | 2 | 1 | -1 |" in markdown
    assert "| Blue Rover | 1 | 2 | +1 |" in markdown
    assert "**Verdict: DIFFER.**" in markdown


def test_compare_different_modes_shows_units_not_delta():
    single = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    approval = simulate_election(10, 3, seed=7, election_id=3, turnout=0.8, mode="approval")
    a = summarize_election(
        _simulated_results(single, "Council", 2, "single", 0),
        single["ballots"], single["voters"], 2,
    )
    b = summarize_election(
        _simulated_results(approval, "Council", 3, "approval", 1),
        approval["ballots"], approval["voters"], 3,
    )
    comparison = compare_elections(a, b)
    assert comparison["same_choices"] is True
    assert "Mode" in comparison["differences"]
    markdown = build_compare(a, b)
    assert "different modes (single vs approval)" in markdown
    assert "no delta is shown" in markdown
    assert "Δ" not in markdown
    assert "| A | " in markdown  # per-choice table still lists both tallies


def test_compare_different_choice_lists_skips_table():
    results_a, ballots_a, voters = _audit_fixture()
    simulated = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    a = summarize_election(results_a, ballots_a, voters, 1)
    b = summarize_election(
        _simulated_results(simulated, "Council", 2, "single", 0),
        simulated["ballots"], simulated["voters"], 2,
    )
    comparison = compare_elections(a, b)
    assert comparison["same_choices"] is False
    markdown = build_compare(a, b)
    assert "different choice lists, so no per-choice table is shown" in markdown


def test_compare_cancelled_has_no_winner():
    results, ballots, voters = _audit_fixture()
    a = summarize_election(results, ballots, voters, 1)
    cancelled = dict(results, cancelled=True)
    b = summarize_election(cancelled, ballots, voters, 1)
    assert b["status"] == "Cancelled"
    assert b["winner_text"] == "— (cancelled)"
    # A cancelled election cannot verify as a finalized result: the
    # audit's finalization check is `finalized and not cancelled`, so
    # the comparison's verdict is FAIL, not DIFFER — the cancelled side
    # has no verifiable result to compare against.
    assert b["verification_valid"] is False
    comparison = compare_elections(a, b)
    assert comparison["same_winner"] is False
    assert comparison["both_verified"] is False
    assert comparison["verdict"] == "FAIL"
    markdown = build_compare(a, b)
    assert "| Status | Finalized | Cancelled | no |" in markdown
    assert "**Verdict: FAIL.**" in markdown


def test_compare_tampered_side_fails_verification():
    results_a, ballots_a, voters = _audit_fixture()
    results_b, ballots_b, _ = _audit_fixture()
    results_b["tallies"] = [1, 2]
    a = summarize_election(results_a, ballots_a, voters, 1)
    b = summarize_election(results_b, ballots_b, voters, 1)
    assert b["verification_valid"] is False
    comparison = compare_elections(a, b)
    assert comparison["both_verified"] is False
    assert comparison["verdict"] == "FAIL"
    markdown = build_compare(a, b)
    # The table still shows the ballots' recomputed figures, not the export's.
    assert "| Red Rover | 2 | 2 | +0 |" in markdown
    assert "**Verdict: FAIL.**" in markdown


def test_compare_top_seats_ranks_both_sides():
    simulated = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    results = _simulated_results(simulated, "Council", 2, "single", 0)
    a = summarize_election(results, simulated["ballots"], simulated["voters"], 2, seats=2)
    b = summarize_election(results, simulated["ballots"], simulated["voters"], 2, seats=2)
    assert "1. " in a["winner_text"] and "2. " in a["winner_text"]
    assert compare_elections(a, b)["verdict"] == "MATCH"


def test_compare_rejects_bad_seats_and_missing_voters():
    results, ballots, voters = _audit_fixture()
    with pytest.raises(ValueError):
        summarize_election(results, ballots, voters, 1, seats=0)
    with pytest.raises(ValueError):
        summarize_election(results, ballots, voters, 1, seats=3)
    with pytest.raises(ValueError):
        summarize_election(results, ballots, [], 1)
    with pytest.raises(ValueError):
        summarize_election(dict(results, choices=[]), ballots, voters, 1)


def test_compare_fixture_matches_rebuilt_comparison():
    fixture = Path(__file__).resolve().parent / "fixtures" / "election-compare.example.md"
    first = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    second = simulate_election(10, 3, seed=11, election_id=3, turnout=0.8)
    a = summarize_election(
        _simulated_results(first, "Council round 1", 2, "single", 0),
        first["ballots"], first["voters"], 2,
    )
    b = summarize_election(
        _simulated_results(second, "Council round 2", 3, "single", 0),
        second["ballots"], second["voters"], 3,
    )
    assert build_compare(a, b) == fixture.read_text(encoding="utf-8")


def _write_compare_fixtures(tmp_path):
    """Write two _audit_fixture triples (A: Red wins, B: Blue wins); return paths."""
    results_a, ballots_a, voters = _audit_fixture()
    results_b, ballots_b, _ = _flipped_fixture()
    files = {}
    for tag, results, ballots in (("a", results_a, ballots_a), ("b", results_b, ballots_b)):
        results_file = tmp_path / ("results-%s.json" % tag)
        ballots_file = tmp_path / ("ballots-%s.json" % tag)
        voters_file = tmp_path / ("voters-%s.json" % tag)
        results_file.write_text(json.dumps(results), encoding="utf-8")
        ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
        save_voter_set(str(voters_file), voters)
        files[tag] = (results_file, ballots_file, voters_file)
    return files


def _compare_cli_args(files, tag):
    results_file, ballots_file, voters_file = files[tag]
    return [
        "--results-" + tag, str(results_file),
        "--ballots-" + tag, str(ballots_file),
        "--voters-" + tag, str(voters_file),
        "--election-id-" + tag, "1",
    ]


def test_cli_compare_full_path_and_out_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    files = _write_compare_fixtures(tmp_path)
    run = _run_cli("compare", *_compare_cli_args(files, "a"), *_compare_cli_args(files, "b"), cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election comparison: Best Mars Rover vs Best Mars Rover")
    assert "| Winner | Red Rover | Blue Rover | no |" in run.stdout
    assert "**Verdict: DIFFER.**" in run.stdout
    out_file = tmp_path / "compare.md"
    run = _run_cli(
        "compare", *_compare_cli_args(files, "a"), *_compare_cli_args(files, "b"),
        "--out", str(out_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["valid"] is True
    assert summary["same_winner"] is False
    assert summary["verdict"] == "DIFFER"
    assert out_file.read_text(encoding="utf-8").startswith("# Election comparison: Best Mars Rover")


def test_cli_compare_tampered_side_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    files = _write_compare_fixtures(tmp_path)
    results_b = json.loads(files["b"][0].read_text(encoding="utf-8"))
    results_b["tallies"] = [2, 1]
    files["b"][0].write_text(json.dumps(results_b), encoding="utf-8")
    run = _run_cli("compare", *_compare_cli_args(files, "a"), *_compare_cli_args(files, "b"), cwd=repo)
    assert run.returncode == 1
    assert "**Verdict: FAIL.**" in run.stdout


def test_cli_compare_archive_path(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive = _archive_fixture()
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli(
        "compare", "--archive-a", str(archive_file), "--archive-b", str(archive_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election comparison: Best Mars Rover vs Best Mars Rover")
    assert "phantom-vote check" in run.stdout
    assert "**Verdict: MATCH.**" in run.stdout


def test_cli_compare_rejects_mixed_or_missing_inputs(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    files = _write_compare_fixtures(tmp_path)
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    run = _run_cli(
        "compare", "--archive-a", str(archive_file),
        "--results-a", str(files["a"][0]),
        *_compare_cli_args(files, "b"), cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli("compare", *_compare_cli_args(files, "a"), "--results-b", str(files["b"][0]), cwd=repo)
    assert run.returncode == 2


# --- Election timeline ------------------------------------------------------


def test_timeline_events_running_tallies_and_leader():
    results, ballots, voters = _audit_fixture()
    timeline = timeline_events(results, ballots, voters, 1)
    assert timeline["title"] == "Best Mars Rover"
    assert timeline["mode"] == "single"
    assert timeline["status"] == "Finalized"
    assert timeline["registered_voters"] == 5
    assert timeline["quorum"] == 0
    assert timeline["milestones"] == []
    events = timeline["events"]
    assert len(events) == 5  # created + 3 ballots + closing
    assert events[0]["kind"] == "created"
    assert events[0]["tallies"] == [0, 0]
    assert events[0]["ballots_cast"] == 0
    assert events[1]["kind"] == "ballot"
    assert events[1]["choice_label"] == "choice 0 (Red Rover)"
    assert events[1]["tallies"] == [1, 0]
    assert events[1]["leader"] == 0
    assert events[1]["ballots_cast"] == 1
    assert events[1]["turnout_pct"] == 20.0
    assert events[1]["valid"] is True
    assert events[2]["tallies"] == [1, 1]
    assert events[2]["leader"] == 0  # tie goes to the earliest choice
    assert events[2]["margin"] == 0
    assert events[2]["turnout_pct"] == 40.0
    assert events[3]["tallies"] == [2, 1]
    assert events[3]["turnout_pct"] == 60.0
    final = timeline["final"]
    assert final["kind"] == "finalized"
    assert final["leader"] == 0
    assert final["leader_name"] == "Red Rover"
    assert final["tallies"] == [2, 1]
    assert timeline["verification_valid"] is True
    assert timeline["verification_passed"] == timeline["verification_total"] == 8


def test_timeline_quorum_milestone():
    simulated = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8, quorum=8)
    results = _simulated_results(simulated, "Council", 2, "single", 0)
    timeline = timeline_events(results, simulated["ballots"], simulated["voters"], 2)
    assert timeline["quorum"] == 8
    assert len(timeline["milestones"]) >= 1
    quorum = [m for m in timeline["milestones"] if m["kind"] == "quorum_reached"]
    assert len(quorum) == 1
    assert quorum[0]["seq"] == 8
    assert "Quorum of 8 reached at ballot 8" in quorum[0]["detail"]
    assert timeline["events"][8]["ballots_cast"] == 8
    assert timeline["final"]["tallies"] == simulated["tallies"]


def test_timeline_leader_change_milestone():
    results, ballots, voters = _flipped_fixture()
    timeline = timeline_events(results, ballots, voters, 1)
    changes = [m for m in timeline["milestones"] if m["kind"] == "leader_change"]
    assert len(changes) == 2
    assert changes[0]["seq"] == 2
    assert "Red Rover" in changes[0]["detail"]
    assert changes[1]["seq"] == 3
    assert "Blue Rover" in changes[1]["detail"]
    assert timeline["events"][1]["leader_name"] == "Blue Rover"
    assert timeline["events"][2]["leader_name"] == "Red Rover"
    assert timeline["events"][3]["leader_name"] == "Blue Rover"


def test_timeline_cancelled_and_unfinalized():
    results, ballots, voters = _audit_fixture()
    cancelled = dict(results, cancelled=True)
    timeline = timeline_events(cancelled, ballots, voters, 1)
    assert timeline["status"] == "Cancelled"
    assert timeline["final"]["kind"] == "cancelled"
    assert "no winner" in timeline["final"]["detail"]
    live = dict(results, finalized=False)
    timeline = timeline_events(live, ballots, voters, 1)
    assert timeline["status"] == "Not finalized"
    assert timeline["final"]["kind"] == "live"
    assert "live leader" in timeline["final"]["detail"]
    assert "not a final result" in timeline["final"]["detail"]


def test_timeline_tampered_export_reports_ballots_figures_and_fail():
    results, ballots, voters = _audit_fixture()
    results["tallies"] = [1, 2]
    results["winning_choice"] = 1
    timeline = timeline_events(results, ballots, voters, 1)
    # The events still show the ballots' recomputed figures, not the export's.
    assert timeline["events"][3]["tallies"] == [2, 1]
    assert timeline["final"]["leader_name"] == "Red Rover"
    assert timeline["verification_valid"] is False
    markdown = build_timeline(results, ballots, voters, 1)
    assert "| 3 | Ballot 3 | choice 0 (Red Rover)" in markdown
    assert "| 2–1 | Red Rover (2) |" in markdown
    assert "**Verdict: FAIL" in markdown


def test_timeline_duplicate_nullifier_listed_but_not_counted():
    results, ballots, voters = _audit_fixture()
    ballots = ballots + [dict(ballots[0])]
    timeline = timeline_events(results, ballots, voters, 1)
    assert len(timeline["events"]) == 6
    duplicate = timeline["events"][4]
    assert duplicate["valid"] is False
    assert duplicate["invalid_reason"] == "duplicate nullifier"
    assert "not counted" in duplicate["detail"]
    assert duplicate["tallies"] == [2, 1]
    assert duplicate["ballots_cast"] == 3
    assert timeline["verification_valid"] is False


def test_timeline_invalid_choice_listed_but_not_counted():
    results, ballots, voters = _audit_fixture()
    # A fresh nullifier with an out-of-range choice.
    outsider = generate_voter_set(1, seed=99)[0]
    bad = {
        "nullifier": "0x" + compute_nullifier(int(outsider["nullifier_secret"], 16), 1).hex(),
        "choice": 9,
    }
    timeline = timeline_events(results, ballots + [bad], voters, 1)
    invalid = timeline["events"][4]
    assert invalid["valid"] is False
    assert invalid["invalid_reason"] == "invalid choice"
    assert invalid["tallies"] == [2, 1]
    assert invalid["ballots_cast"] == 3


def test_timeline_ranked_mode_counts_borda_points():
    simulated = simulate_election(10, 3, seed=7, election_id=3, turnout=0.8, mode="ranked")
    results = _simulated_results(simulated, "Ranked council", 3, "ranked", 2)
    timeline = timeline_events(results, simulated["ballots"], simulated["voters"], 3)
    first = timeline["events"][1]
    assert first["choice_label"].startswith("ranks ")
    # Each ranked ballot hands out 2 + 1 + 0 = 3 Borda points.
    assert sum(timeline["events"][1]["tallies"]) == 3
    assert timeline["final"]["tallies"] == simulated["tallies"]
    markdown = build_timeline(results, simulated["ballots"], simulated["voters"], 3)
    assert "mode ranked" in markdown
    assert "ranks " in markdown


def test_timeline_weighted_mode_counts_weight():
    simulated = simulate_election(10, 3, seed=7, election_id=4, turnout=0.8, mode="weighted")
    results = _simulated_results(simulated, "Weighted council", 4, "weighted", 3)
    timeline = timeline_events(results, simulated["ballots"], simulated["voters"], 4)
    first = timeline["events"][1]
    assert "weight" in first["choice_label"]
    assert timeline["final"]["tallies"] == simulated["tallies"]
    assert sum(timeline["final"]["tallies"]) == sum(
        b["weight"] for b in simulated["ballots"]
    )


def test_timeline_rejects_missing_voters_and_empty_choices():
    results, ballots, voters = _audit_fixture()
    with pytest.raises(ValueError):
        timeline_events(results, ballots, [], 1)
    with pytest.raises(ValueError):
        timeline_events(dict(results, choices=[]), ballots, voters, 1)


def test_timeline_escapes_pipe_in_choice_name():
    results, ballots, voters = _audit_fixture()
    results["choices"] = ["Red | Rover", "Blue Rover"]
    markdown = build_timeline(results, ballots, voters, 1)
    assert "choice 0 (Red \\| Rover)" in markdown


def test_timeline_from_archive_marks_phantom_check_unavailable():
    archive = _archive_fixture()
    verification = verify_archive(archive)
    verification = {
        "checks": verification["checks"],
        "valid": verification["valid"],
        "note": "phantom-vote check could not run from an archive",
    }
    timeline = timeline_events(
        archive["election"], archive["ballots"], [], archive["election"]["election_id"],
        verification=verification,
    )
    assert timeline["verification_valid"] is True
    markdown = build_timeline(
        archive["election"], archive["ballots"], [], archive["election"]["election_id"],
        verification=verification,
    )
    assert "phantom-vote check could not run from an archive" in markdown
    assert "**Verdict: PASS" in markdown


def test_timeline_fixture_matches_rebuilt_timeline():
    fixture = Path(__file__).resolve().parent / "fixtures" / "election-timeline.example.md"
    simulated = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8, quorum=8)
    results = _simulated_results(simulated, "Council", 2, "single", 0)
    assert build_timeline(results, simulated["ballots"], simulated["voters"], 2) == fixture.read_text(encoding="utf-8")


def _write_timeline_fixture(tmp_path):
    """Write the _audit_fixture triple to files; return the paths."""
    results, ballots, voters = _audit_fixture()
    results_file = tmp_path / "results.json"
    ballots_file = tmp_path / "ballots.json"
    voters_file = tmp_path / "voters.json"
    results_file.write_text(json.dumps(results), encoding="utf-8")
    ballots_file.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_file), voters)
    return results_file, ballots_file, voters_file


def test_cli_timeline_full_path_and_out_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_file, ballots_file, voters_file = _write_timeline_fixture(tmp_path)
    run = _run_cli(
        "timeline", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election timeline: Best Mars Rover")
    assert "Election 1 · mode single · Finalized" in run.stdout
    assert "| 1 | Ballot 1 | choice 0 (Red Rover)" in run.stdout
    assert "**Verdict: PASS" in run.stdout
    out_file = tmp_path / "timeline.md"
    run = _run_cli(
        "timeline", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", "--out", str(out_file),
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["valid"] is True
    assert out_file.read_text(encoding="utf-8").startswith("# Election timeline: Best Mars Rover")


def test_cli_timeline_tampered_export_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_file, ballots_file, voters_file = _write_timeline_fixture(tmp_path)
    results = json.loads(results_file.read_text(encoding="utf-8"))
    results["tallies"] = [1, 2]
    results_file.write_text(json.dumps(results), encoding="utf-8")
    run = _run_cli(
        "timeline", "--results", str(results_file), "--ballots", str(ballots_file),
        "--voters", str(voters_file), "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 1
    assert "**Verdict: FAIL" in run.stdout
    assert "| 2–1 | Red Rover (2) |" in run.stdout


def test_cli_timeline_archive_path(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive = _archive_fixture()
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli("timeline", "--archive", str(archive_file), "--election-id", "1", cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election timeline: Best Mars Rover")
    assert "phantom-vote check" in run.stdout
    assert "**Verdict: PASS" in run.stdout


def test_cli_timeline_rejects_mixed_or_missing_inputs(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_file, ballots_file, voters_file = _write_timeline_fixture(tmp_path)
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    run = _run_cli(
        "timeline", "--archive", str(archive_file), "--results", str(results_file),
        "--election-id", "1", cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli("timeline", "--results", str(results_file), "--election-id", "1", cwd=repo)
    assert run.returncode == 2


# --- Election digest --------------------------------------------------------


def _digest_summaries():
    """Two simulated elections: Council round 1 (seed 7) and round 2 (seed 11)."""
    first = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    second = simulate_election(10, 3, seed=11, election_id=3, turnout=0.8)
    a = summarize_election(
        _simulated_results(first, "Council round 1", 2, "single", 0),
        first["ballots"], first["voters"], 2,
    )
    b = summarize_election(
        _simulated_results(second, "Council round 2", 3, "single", 0),
        second["ballots"], second["voters"], 3,
    )
    return a, b


def test_digest_orders_by_election_id_and_totals():
    a, b = _digest_summaries()
    digest = digest_elections([b, a])
    assert digest["elections"] == 2
    assert digest["election_ids"] == [2, 3]
    assert digest["verified"] == 2
    assert digest["failed_ids"] == []
    assert digest["all_verified"] is True
    assert digest["verdict"] == "ALL VERIFIED"
    assert digest["ballots_cast"] == 16
    assert digest["registered_voters"] == 20
    assert digest["finalized"] == 2
    assert digest["cancelled"] == 0
    assert digest["not_finalized"] == 0
    markdown = build_digest([b, a])
    assert markdown.startswith("# Election digest\n\n2 elections · 16 ballots cast · 2/2 verified")
    assert "| 2 | Council round 1 | single | Finalized | 8 | 80.00% | none set | A | PASS 12/12 |" in markdown
    assert "| 3 | Council round 2 | single | Finalized | 8 | 80.00% | none set | A | PASS 12/12 |" in markdown
    assert markdown.index("| 2 | Council round 1") < markdown.index("| 3 | Council round 2")
    assert "- Elections: 2 (2 finalized, 0 cancelled, 0 not finalized)" in markdown
    assert "- Ballots cast: 16 of 20 registered voters" in markdown
    assert "- Verified: 2/2" in markdown
    assert "**Verdict: ALL VERIFIED.**" in markdown


def test_digest_failed_election_names_it_and_verdict():
    a, _ = _digest_summaries()
    second = simulate_election(10, 3, seed=11, election_id=3, turnout=0.8)
    results = _simulated_results(second, "Council round 2", 3, "single", 0)
    results["tallies"] = [0, 8, 0]
    results["winning_choice"] = 1
    bad = summarize_election(results, second["ballots"], second["voters"], 3)
    assert bad["verification_valid"] is False
    digest = digest_elections([a, bad])
    assert digest["verified"] == 1
    assert digest["failed_ids"] == [3]
    assert digest["all_verified"] is False
    assert digest["verdict"] == "SOME FAILED"
    markdown = build_digest([a, bad])
    assert "**Verdict: SOME FAILED.**" in markdown
    assert "- Failed verification: election 3" in markdown
    # The row still shows the ballots' recomputed figures, not the export's.
    assert "| 3 | Council round 2 | single | Finalized | 8 | 80.00% | none set | A |" in markdown


def test_digest_cancelled_and_unfinalized_counts():
    first = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    second = simulate_election(10, 3, seed=11, election_id=3, turnout=0.8)
    third = simulate_election(10, 3, seed=13, election_id=4, turnout=0.8)
    a = summarize_election(
        _simulated_results(first, "Council round 1", 2, "single", 0),
        first["ballots"], first["voters"], 2,
    )
    cancelled_results = _simulated_results(second, "Council round 2", 3, "single", 0)
    cancelled_results["cancelled"] = True
    b = summarize_election(cancelled_results, second["ballots"], second["voters"], 3)
    live_results = _simulated_results(third, "Council round 3", 4, "single", 0)
    live_results["finalized"] = False
    c = summarize_election(live_results, third["ballots"], third["voters"], 4)
    digest = digest_elections([a, b, c])
    assert digest["finalized"] == 1
    assert digest["cancelled"] == 1
    assert digest["not_finalized"] == 1
    markdown = build_digest([a, b, c])
    assert "- Elections: 3 (1 finalized, 1 cancelled, 1 not finalized)" in markdown
    assert "| 3 | Council round 2 | single | Cancelled | 8 | 80.00% | none set | — (cancelled) |" in markdown
    assert "| 4 | Council round 3 | single | Not finalized | 8 | 80.00% | none set | A (live leader) |" in markdown


def test_digest_rejects_empty_and_duplicate_ids():
    with pytest.raises(ValueError, match="at least one"):
        digest_elections([])
    with pytest.raises(ValueError, match="at least one"):
        build_digest([])
    a, _ = _digest_summaries()
    with pytest.raises(ValueError, match="got election 2 twice"):
        digest_elections([a, a])


def test_digest_fixture_matches_rebuilt_digest():
    fixture = Path(__file__).resolve().parent / "fixtures" / "election-digest.example.md"
    a, b = _digest_summaries()
    assert build_digest([a, b]) == fixture.read_text(encoding="utf-8")


def test_digest_escapes_pipe_in_title():
    a, _ = _digest_summaries()
    piped = dict(a, title="Council | round 1")
    assert "| Council \\| round 1 |" in build_digest([piped])


def test_digest_top_seats_lists_winners():
    first = simulate_election(10, 3, seed=7, election_id=2, turnout=0.8)
    ranked = summarize_election(
        _simulated_results(first, "Council round 1", 2, "single", 0),
        first["ballots"], first["voters"], 2, seats=2,
    )
    assert "1. A, 2. " in build_digest([ranked])


def _write_digest_archives(tmp_path):
    """Write two archive files (elections 1 and 2); return their paths."""
    paths = []
    for election_id in (1, 2):
        archive = _archive_fixture(election_id)
        path = tmp_path / ("election-%d-archive.json" % election_id)
        path.write_text(json.dumps(archive), encoding="utf-8")
        paths.append(path)
    return paths


def test_cli_digest_archives_and_out_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    first, second = _write_digest_archives(tmp_path)
    run = _run_cli("digest", "--archive", str(first), "--archive", str(second), cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election digest\n\n2 elections · 6 ballots cast · 2/2 verified")
    assert "| 1 | Best Mars Rover | single | Finalized | 3 | 60.00% | 2 (met) | Red Rover | PASS 13/13 |" in run.stdout
    assert "| 2 | Best Mars Rover | single | Finalized | 3 | 60.00% | 2 (met) | Red Rover | PASS 13/13 |" in run.stdout
    assert "phantom-vote check" in run.stdout
    assert "**Verdict: ALL VERIFIED.**" in run.stdout
    out_file = tmp_path / "digest.md"
    run = _run_cli(
        "digest", "--archive", str(first), "--archive", str(second),
        "--out", str(out_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["elections"] == [1, 2]
    assert summary["verified"] == 2
    assert summary["total"] == 2
    assert summary["valid"] is True
    assert summary["verdict"] == "ALL VERIFIED"
    assert out_file.read_text(encoding="utf-8").startswith("# Election digest")


def test_cli_digest_dir(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archives_dir = tmp_path / "archives"
    archives_dir.mkdir()
    _write_digest_archives(archives_dir)
    run = _run_cli("digest", "--dir", str(archives_dir), cwd=repo)
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Election digest\n\n2 elections · 6 ballots cast · 2/2 verified")
    assert "**Verdict: ALL VERIFIED.**" in run.stdout


def test_cli_digest_tampered_archive_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive = _archive_fixture()
    archive["election"]["tallies"] = [1, 2]
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli("digest", "--archive", str(archive_file), cwd=repo)
    assert run.returncode == 1
    assert "**Verdict: SOME FAILED.**" in run.stdout
    assert "- Failed verification: election 1" in run.stdout


def test_cli_digest_same_file_twice_reads_once(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    run = _run_cli("digest", "--archive", str(archive_file), "--archive", str(archive_file), cwd=repo)
    assert run.returncode == 0, run.stderr
    assert "1 election · 3 ballots cast · 1/1 verified" in run.stdout


def test_cli_digest_rejects_missing_and_duplicate_election(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    run = _run_cli("digest", cwd=repo)
    assert run.returncode == 2
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    run = _run_cli("digest", "--dir", str(empty_dir), cwd=repo)
    assert run.returncode == 2
    run = _run_cli("digest", "--dir", str(tmp_path / "nope"), cwd=repo)
    assert run.returncode == 2
    archive = _archive_fixture()
    first = tmp_path / "a.json"
    second = tmp_path / "b.json"
    first.write_text(json.dumps(archive), encoding="utf-8")
    second.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli("digest", "--archive", str(first), "--archive", str(second), cwd=repo)
    assert run.returncode == 2
    assert "got election 1 twice" in run.stderr


def _receipt_fixture(election_id=1):
    """A valid triple plus the receipt of its second ballot (choice 1)."""
    results, ballots, voters = _audit_fixture(election_id)
    receipt = "0x" + receipt_for_ballot(ballots[1], election_id).hex()
    return results, ballots, voters, receipt


def test_verify_receipt_counted_ballot_passes():
    results, ballots, voters, receipt = _receipt_fixture()
    report = verify_receipt(results, ballots, voters, receipt, 1)
    assert report["valid"] is True
    assert report["found"] is True
    assert report["counted"] is True
    assert report["position"] == 2
    assert report["ballot"] == ballots[1]
    assert report["receipt"] == receipt
    assert all(report["checks"].values())
    assert report["checks"]["nullifier_from_registered_voter"] is True
    assert report["note"] is None
    # Raw bytes work the same as the hex string.
    raw = verify_receipt(results, ballots, voters, bytes.fromhex(receipt[2:]), 1)
    assert raw["valid"] is True


def test_verify_receipt_absent_receipt_fails():
    results, ballots, voters, _ = _receipt_fixture()
    report = verify_receipt(results, ballots, voters, "0x" + "00" * 32, 1)
    assert report["valid"] is False
    assert report["found"] is False
    assert report["counted"] is False
    assert report["position"] is None
    assert report["ballot"] is None
    assert report["checks"]["receipt_found"] is False
    assert report["checks"]["ballot_counted"] is False
    # The election itself is fine: only the receipt checks fail.
    assert report["checks"]["election_id_matches"] is True
    assert report["checks"]["election_finalized"] is True


def test_verify_receipt_wrong_election_fails():
    results, ballots, voters, _ = _receipt_fixture()
    ballots_2 = [
        {"nullifier": "0x" + compute_nullifier(int(voters[i]["nullifier_secret"], 16), 2).hex(), "choice": c}
        for i, c in [(0, 0), (1, 1), (2, 0)]
    ]
    other = "0x" + receipt_for_ballot(ballots_2[1], 2).hex()
    report = verify_receipt(results, ballots, voters, other, 1)
    assert report["valid"] is False
    assert report["found"] is False
    # The same receipt against election 2 (with its own ballots) is found.
    results_2 = dict(results, election_id=2)
    assert verify_receipt(results_2, ballots_2, voters, other, 2)["valid"] is True


def test_verify_receipt_duplicate_nullifier_found_but_not_counted():
    results, ballots, voters, receipt = _receipt_fixture()
    doubled = ballots + [dict(ballots[1])]
    report = verify_receipt(results, doubled, voters, receipt, 1)
    assert report["found"] is True
    assert report["counted"] is False
    assert report["valid"] is False
    assert report["checks"]["receipt_found"] is True
    assert report["checks"]["ballot_counted"] is False


def test_verify_receipt_invalid_choice_found_but_not_counted():
    results, ballots, voters, _ = _receipt_fixture()
    bad = dict(ballots[1], choice=99)
    receipt = "0x" + receipt_for_ballot(bad, 1).hex()
    report = verify_receipt(results, ballots + [bad], voters, receipt, 1)
    assert report["found"] is True
    assert report["counted"] is False
    assert report["valid"] is False
    assert report["checks"]["ballot_counted"] is False


def test_verify_receipt_unfinalized_and_cancelled_fail():
    results, ballots, voters, receipt = _receipt_fixture()
    live = dict(results, finalized=False)
    assert verify_receipt(live, ballots, voters, receipt, 1)["checks"]["election_finalized"] is False
    cancelled = dict(results, cancelled=True)
    assert verify_receipt(cancelled, ballots, voters, receipt, 1)["checks"]["election_finalized"] is False


def test_verify_receipt_phantom_nullifier_fails_registered_check():
    results, ballots, voters, _ = _receipt_fixture()
    phantom = {
        "nullifier": "0x" + compute_nullifier(0xDEAD, 1).hex(),
        "choice": 0,
    }
    receipt = "0x" + receipt_for_ballot(phantom, 1).hex()
    report = verify_receipt(results, ballots + [phantom], voters, receipt, 1)
    assert report["found"] is True
    assert report["counted"] is True
    assert report["checks"]["nullifier_from_registered_voter"] is False
    assert report["valid"] is False


def test_verify_receipt_archive_mode_skips_registered_check():
    results, ballots, _, receipt = _receipt_fixture()
    report = verify_receipt(results, ballots, None, receipt, 1)
    assert report["valid"] is True
    assert "nullifier_from_registered_voter" not in report["checks"]
    assert report["note"] is not None
    assert "registered-voter check" in report["note"]


def test_verify_receipt_rejects_bad_receipts():
    results, ballots, voters, _ = _receipt_fixture()
    with pytest.raises(ValueError, match="0x-prefixed"):
        verify_receipt(results, ballots, voters, "not-hex", 1)
    with pytest.raises(ValueError, match="32 bytes"):
        verify_receipt(results, ballots, voters, "0x1234", 1)
    with pytest.raises(ValueError, match="32 bytes"):
        verify_receipt(results, ballots, voters, b"\x00" * 31, 1)
    with pytest.raises(ValueError, match="0x-prefixed"):
        verify_receipt(results, ballots, voters, 1234, 1)


def test_verify_receipt_election_id_mismatch_fails():
    results, ballots, voters, receipt = _receipt_fixture()
    report = verify_receipt(results, ballots, voters, receipt, 2)
    assert report["checks"]["election_id_matches"] is False
    assert report["checks"]["receipt_found"] is False
    assert report["valid"] is False


def test_build_receipt_report_counted():
    results, ballots, voters, receipt = _receipt_fixture()
    report = build_receipt_report(results, ballots, voters, receipt, 1)
    assert report.startswith("# Ballot receipt verification: Best Mars Rover\n")
    assert "Receipt `%s` · Election 1 · mode single · Finalized" % receipt in report
    assert "**Verdict: COUNTED — ballot #2 of 3.**" in report
    assert "- Ballot: nullifier `0x1584454597b8f82a97c4884796ce56d7e48a82d72c6cdaf80e0e1a485879abec`, choice 1 (Blue Rover)." in report
    assert "| receipt_found | PASS |" in report
    assert "| ballot_counted | PASS |" in report
    assert "the voter stays anonymous" in report


def test_build_receipt_report_not_found():
    results, ballots, voters, _ = _receipt_fixture()
    report = build_receipt_report(results, ballots, voters, "0x" + "00" * 32, 1)
    assert "**Verdict: NOT FOUND.**" in report
    assert "No published ballot has this receipt" in report
    assert "| receipt_found | FAIL |" in report
    assert "Ballot: nullifier" not in report


def test_build_receipt_report_found_but_not_counted_duplicate():
    results, ballots, voters, receipt = _receipt_fixture()
    report = build_receipt_report(results, ballots + [dict(ballots[1])], voters, receipt, 1)
    assert "**Verdict: FOUND BUT NOT COUNTED — ballot #2 of 4.**" in report
    assert "its nullifier appears 2 times in the published list" in report
    assert "| ballot_counted | FAIL |" in report


def test_build_receipt_report_found_but_not_counted_invalid_choice():
    results, ballots, voters, _ = _receipt_fixture()
    # A unique nullifier (so the duplicate explanation cannot fire) with
    # an out-of-range choice: found, but the ballot never counted.
    bad = {
        "nullifier": "0x" + compute_nullifier(0xDEAD, 1).hex(),
        "choice": 99,
    }
    receipt = "0x" + receipt_for_ballot(bad, 1).hex()
    report = build_receipt_report(results, ballots + [bad], voters, receipt, 1)
    assert "**Verdict: FOUND BUT NOT COUNTED — ballot #4 of 4.**" in report
    assert "but the ballot's choice is not valid for this election" in report


def test_build_receipt_report_archive_note():
    results, ballots, _, receipt = _receipt_fixture()
    report = build_receipt_report(results, ballots, None, receipt, 1)
    assert "**Verdict: COUNTED — ballot #2 of 3.**" in report
    assert "no voter set was given" in report


def test_build_receipt_report_ranked_mode_labels_ranking():
    simulated = simulate_election(6, 3, seed=5, election_id=3, mode="ranked")
    results = _simulated_results(simulated, "Ranked council", 3, "ranked", 2)
    ballot = simulated["ballots"][0]
    receipt = "0x" + receipt_for_ballot(ballot, 3, "ranked").hex()
    report = build_receipt_report(
        results, simulated["ballots"], simulated["voters"], receipt, 3, mode="ranked"
    )
    assert "**Verdict: COUNTED — ballot #1 of" in report
    assert "ranks " in report
    assert "mode ranked" in report


def test_build_receipt_report_weighted_mode_labels_weight():
    simulated = simulate_election(6, 3, seed=5, election_id=3, mode="weighted")
    results = _simulated_results(simulated, "Weighted council", 3, "weighted", 3)
    ballot = simulated["ballots"][0]
    receipt = "0x" + receipt_for_ballot(ballot, 3, "weighted").hex()
    report = build_receipt_report(
        results, simulated["ballots"], simulated["voters"], receipt, 3, mode="weighted"
    )
    assert "**Verdict: COUNTED — ballot #1 of" in report
    assert "weight %d" % ballot["weight"] in report
    assert "mode weighted" in report


def test_build_receipt_report_escapes_pipe_in_title():
    results, ballots, voters, receipt = _receipt_fixture()
    piped = dict(results, title="Best | Rover")
    assert "# Ballot receipt verification: Best \\| Rover" in build_receipt_report(
        piped, ballots, voters, receipt, 1
    )


def test_build_receipt_report_cancelled_election():
    results, ballots, voters, receipt = _receipt_fixture()
    cancelled = dict(results, cancelled=True)
    report = build_receipt_report(cancelled, ballots, voters, receipt, 1)
    assert "mode single · Cancelled" in report
    assert "| election_finalized | FAIL |" in report
    assert "**Verdict: COUNTED" not in report


def _write_receipt_triple(tmp_path):
    """Write an export triple (results/ballots/voters) plus the receipt of its second ballot."""
    results, ballots, voters, receipt = _receipt_fixture()
    results_path = tmp_path / "results.json"
    ballots_path = tmp_path / "ballots.json"
    voters_path = tmp_path / "voters.json"
    results_path.write_text(json.dumps(results), encoding="utf-8")
    ballots_path.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_path), voters)
    return results_path, ballots_path, voters_path, receipt


def test_cli_verify_receipt_full_path_and_out_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, receipt = _write_receipt_triple(tmp_path)
    run = _run_cli(
        "verify-receipt", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1", "--receipt", receipt, cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Ballot receipt verification: Best Mars Rover\n")
    assert "**Verdict: COUNTED — ballot #2 of 3.**" in run.stdout
    out_file = tmp_path / "receipt.md"
    run = _run_cli(
        "verify-receipt", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1", "--receipt", receipt,
        "--out", str(out_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["election_id"] == 1
    assert summary["receipt"] == receipt
    assert summary["found"] is True
    assert summary["counted"] is True
    assert summary["valid"] is True
    assert out_file.read_text(encoding="utf-8").startswith("# Ballot receipt verification")


def test_cli_verify_receipt_absent_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    run = _run_cli(
        "verify-receipt", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipt", "0x" + "00" * 32, cwd=repo,
    )
    assert run.returncode == 1
    assert "**Verdict: NOT FOUND.**" in run.stdout


def test_cli_verify_receipt_archive_and_receipt_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    _, _, _, receipt = _receipt_fixture()
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    receipt_file = tmp_path / "receipt.json"
    receipt_file.write_text(json.dumps({"receipt": receipt}), encoding="utf-8")
    run = _run_cli(
        "verify-receipt", "--archive", str(archive_file),
        "--receipt-file", str(receipt_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert "**Verdict: COUNTED — ballot #2 of 3.**" in run.stdout
    assert "no voter set was given" in run.stdout


def test_cli_verify_receipt_tampered_archive_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    _, _, _, receipt = _receipt_fixture()
    archive = _archive_fixture()
    archive["election"]["tallies"] = [1, 2]
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli(
        "verify-receipt", "--archive", str(archive_file), "--receipt", receipt, cwd=repo,
    )
    assert run.returncode == 1
    assert "failed verification" in run.stdout
    assert "attestation_matches" in run.stdout


def test_cli_verify_receipt_rejects_mixed_or_missing_inputs(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, receipt = _write_receipt_triple(tmp_path)
    receipt_file = tmp_path / "receipt.json"
    receipt_file.write_text(json.dumps({"receipt": receipt}), encoding="utf-8")
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    base = [
        "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
    ]
    run = _run_cli("verify-receipt", *base, cwd=repo)
    assert run.returncode == 2
    run = _run_cli(
        "verify-receipt", *base, "--receipt", receipt,
        "--receipt-file", str(receipt_file), cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli(
        "verify-receipt", *base, "--archive", str(archive_file),
        "--receipt", receipt, cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli(
        "verify-receipt", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--receipt", receipt, cwd=repo,
    )
    assert run.returncode == 2


def test_cli_verify_receipts_full_path_and_out_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    _, _, _, receipts = _receipts_fixture()
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipt", receipts[0], "--receipt", receipts[1], "--receipt", receipts[2],
        cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("# Batch ballot receipt verification: Best Mars Rover\n")
    assert "**Verdict: ALL COUNTED — 3 of 3 receipts.**" in run.stdout
    out_file = tmp_path / "receipts.md"
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipt", receipts[0], "--receipt", receipts[2],
        "--out", str(out_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["election_id"] == 1
    assert summary["total"] == 2
    assert summary["counted"] == 2
    assert summary["found_not_counted"] == 0
    assert summary["not_found"] == 0
    assert summary["duplicates"] == []
    assert summary["valid"] is True
    assert out_file.read_text(encoding="utf-8").startswith("# Batch ballot receipt verification")


def test_cli_verify_receipts_receipts_file(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    _, _, _, receipts = _receipts_fixture()
    receipts_file = tmp_path / "receipts.json"
    receipts_file.write_text(json.dumps({"receipts": receipts}), encoding="utf-8")
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipts", str(receipts_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert "**Verdict: ALL COUNTED — 3 of 3 receipts.**" in run.stdout
    # A bare JSON list works the same as the {"receipts": [...]} object.
    receipts_file.write_text(json.dumps(receipts), encoding="utf-8")
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipts", str(receipts_file), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert "**Verdict: ALL COUNTED — 3 of 3 receipts.**" in run.stdout


def test_cli_verify_receipts_mixed_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    _, _, _, receipts = _receipts_fixture()
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipt", receipts[0], "--receipt", "0x" + "00" * 32, cwd=repo,
    )
    assert run.returncode == 1
    assert "**Verdict: SOME FAILED — 1 counted, 0 found but not counted, 1 not found, 0 duplicate.**" in run.stdout


def test_cli_verify_receipts_duplicate_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    _, _, _, receipts = _receipts_fixture()
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--receipt", receipts[1], "--receipt", receipts[1], cwd=repo,
    )
    assert run.returncode == 1
    assert "## Duplicates" in run.stdout
    assert "- `%s`" % receipts[1] in run.stdout


def test_cli_verify_receipts_archive_path(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    _, _, _, receipts = _receipts_fixture()
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    run = _run_cli(
        "verify-receipts", "--archive", str(archive_file),
        "--receipt", receipts[0], "--receipt", receipts[2], cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    assert "**Verdict: ALL COUNTED — 2 of 2 receipts.**" in run.stdout
    assert "no voter set was given" in run.stdout


def test_cli_verify_receipts_tampered_archive_exits_1(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    _, _, _, receipts = _receipts_fixture()
    archive = _archive_fixture()
    archive["election"]["tallies"] = [1, 2]
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    run = _run_cli(
        "verify-receipts", "--archive", str(archive_file),
        "--receipt", receipts[0], cwd=repo,
    )
    assert run.returncode == 1
    assert "failed verification" in run.stdout
    assert "attestation_matches" in run.stdout


def test_cli_verify_receipts_rejects_mixed_or_missing_inputs(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    _, _, _, receipts = _receipts_fixture()
    receipts_file = tmp_path / "receipts.json"
    receipts_file.write_text(json.dumps({"receipts": receipts}), encoding="utf-8")
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    base = [
        "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
    ]
    run = _run_cli("verify-receipts", *base, cwd=repo)
    assert run.returncode == 2
    run = _run_cli(
        "verify-receipts", *base, "--receipt", receipts[0],
        "--receipts", str(receipts_file), cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli(
        "verify-receipts", *base, "--archive", str(archive_file),
        "--receipt", receipts[0], cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli(
        "verify-receipts", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--receipt", receipts[0], cwd=repo,
    )
    assert run.returncode == 2


def test_receipts_fixture_matches_rebuilt_report():
    fixture = Path(__file__).resolve().parent / "fixtures" / "election-receipts.example.md"
    results, ballots, voters, receipts = _receipts_fixture()
    assert build_receipts_report(results, ballots, voters, receipts, 1) == fixture.read_text(encoding="utf-8")


def test_receipt_fixture_matches_rebuilt_report():
    fixture = Path(__file__).resolve().parent / "fixtures" / "election-receipt.example.md"
    results, ballots, voters, receipt = _receipt_fixture()
    assert build_receipt_report(results, ballots, voters, receipt, 1) == fixture.read_text(encoding="utf-8")


def _receipts_fixture(election_id=1):
    """A valid triple plus the receipts of all three of its ballots."""
    results, ballots, voters = _audit_fixture(election_id)
    receipts = [
        "0x" + receipt_for_ballot(ballot, election_id).hex() for ballot in ballots
    ]
    return results, ballots, voters, receipts


def test_verify_receipts_all_counted_passes():
    results, ballots, voters, receipts = _receipts_fixture()
    report = verify_receipts(results, ballots, voters, receipts, 1)
    assert report["valid"] is True
    assert report["total"] == 3
    assert report["counts"] == {"counted": 3, "found_not_counted": 0, "not_found": 0}
    assert report["duplicates"] == []
    assert report["note"] is None
    assert [entry["position"] for entry in report["receipts"]] == [1, 2, 3]
    assert all(entry["valid"] for entry in report["receipts"])


def test_verify_receipts_mixed_verdicts():
    results, ballots, voters, receipts = _receipts_fixture()
    # One counted, one absent, one found but not counted (duplicated ballot).
    duplicated = ballots + [dict(ballots[1])]
    report = verify_receipts(
        results, duplicated, voters,
        [receipts[0], "0x" + "00" * 32, receipts[1]], 1,
    )
    assert report["valid"] is False
    assert report["counts"] == {"counted": 1, "found_not_counted": 1, "not_found": 1}
    assert report["duplicates"] == []
    assert report["receipts"][0]["valid"] is True
    assert report["receipts"][1]["found"] is False
    assert report["receipts"][2]["found"] is True
    assert report["receipts"][2]["counted"] is False


def test_verify_receipts_duplicate_input_receipt_flagged():
    results, ballots, voters, receipts = _receipts_fixture()
    report = verify_receipts(results, ballots, voters, [receipts[0], receipts[0], receipts[2]], 1)
    assert report["valid"] is False
    assert report["duplicates"] == [receipts[0]]
    # Both copies verify individually, so the counts still show them
    # as counted — the batch fails only on the duplicate.
    assert report["counts"]["counted"] == 3


def test_verify_receipts_duplicate_listed_once():
    results, ballots, voters, receipts = _receipts_fixture()
    report = verify_receipts(
        results, ballots, voters, [receipts[1], receipts[1], receipts[1]], 1
    )
    assert report["duplicates"] == [receipts[1]]


def test_verify_receipts_empty_list_raises():
    results, ballots, voters, _ = _receipts_fixture()
    with pytest.raises(ValueError, match="at least one receipt"):
        verify_receipts(results, ballots, voters, [], 1)


def test_verify_receipts_bad_receipt_raises():
    results, ballots, voters, _ = _receipts_fixture()
    with pytest.raises(ValueError, match="not valid hex"):
        verify_receipts(results, ballots, voters, ["0xZZ"], 1)


def test_verify_receipts_without_voter_set_skips_registered_check():
    results, ballots, _, receipts = _receipts_fixture()
    report = verify_receipts(results, ballots, None, receipts, 1)
    assert report["valid"] is True
    assert "no voter set was given" in report["note"]
    assert "nullifier_from_registered_voter" not in report["receipts"][0]["checks"]


def test_verify_receipts_cancelled_election_fails():
    results, ballots, voters, receipts = _receipts_fixture()
    cancelled = dict(results, cancelled=True)
    report = verify_receipts(cancelled, ballots, voters, receipts, 1)
    assert report["valid"] is False
    assert report["counts"]["counted"] == 0
    assert all(
        entry["checks"]["election_finalized"] is False
        for entry in report["receipts"]
    )


def test_build_receipts_report_all_counted():
    results, ballots, voters, receipts = _receipts_fixture()
    report = build_receipts_report(results, ballots, voters, receipts, 1)
    assert report.startswith("# Batch ballot receipt verification: Best Mars Rover\n")
    assert "3 receipts · Election 1 · mode single · Finalized" in report
    assert "**Verdict: ALL COUNTED — 3 of 3 receipts.**" in report
    assert "| COUNTED | 3 |" in report
    assert "| NOT FOUND | 0 |" in report
    assert "| `%s` | COUNTED | #1 of 3 | choice 0 (Red Rover) |" % receipts[0] in report
    assert "| `%s` | COUNTED | #2 of 3 | choice 1 (Blue Rover) |" % receipts[1] in report
    assert "## Duplicates" not in report
    assert "## Failing checks" not in report
    assert "the voters stay anonymous" in report


def test_build_receipts_report_mixed_verdicts():
    results, ballots, voters, receipts = _receipts_fixture()
    duplicated = ballots + [dict(ballots[1])]
    report = build_receipts_report(
        results, duplicated, voters,
        [receipts[0], "0x" + "00" * 32, receipts[1]], 1,
    )
    assert "**Verdict: SOME FAILED — 1 counted, 1 found but not counted, 1 not found, 0 duplicate.**" in report
    assert "| FOUND BUT NOT COUNTED | 1 |" in report
    assert "| `%s` | COUNTED | #1 of 4 |" % receipts[0] in report
    assert "| `%s` | NOT FOUND | — | — |" % ("0x" + "00" * 32) in report
    assert "## Failing checks" in report
    assert "receipt_found" in report


def test_build_receipts_report_duplicates_section():
    results, ballots, voters, receipts = _receipts_fixture()
    report = build_receipts_report(
        results, ballots, voters, [receipts[0], receipts[0]], 1
    )
    assert "**Verdict: SOME FAILED — 2 counted, 0 found but not counted, 0 not found, 1 duplicate.**" in report
    assert "## Duplicates" in report
    assert "submitted more than once" in report
    assert "- `%s`" % receipts[0] in report


def test_build_receipts_report_archive_note():
    results, ballots, _, receipts = _receipts_fixture()
    report = build_receipts_report(results, ballots, None, receipts, 1)
    assert "**Verdict: ALL COUNTED — 3 of 3 receipts.**" in report
    assert "no voter set was given" in report


def test_build_receipts_report_escapes_pipe_in_title():
    results, ballots, voters, receipts = _receipts_fixture()
    piped = dict(results, title="Best | Rover")
    assert "# Batch ballot receipt verification: Best \\| Rover" in build_receipts_report(
        piped, ballots, voters, receipts, 1
    )


def _parse_csv(text):
    import csv as csv_module

    return list(csv_module.reader(text.splitlines()))


def test_build_ballot_csv_rows_and_receipts():
    results, ballots, voters = _audit_fixture()
    rows = _parse_csv(build_ballot_csv(results, ballots, 1))
    assert rows[0] == ["index", "nullifier", "choice", "choice_label", "weight", "vote_data", "receipt"]
    assert len(rows) == 4
    assert rows[1][0] == "1"
    assert rows[1][1] == ballots[0]["nullifier"]
    assert rows[1][2] == "0"
    assert rows[1][3] == "choice 0 (Red Rover)"
    assert rows[1][4] == ""
    assert rows[1][5] == "0"
    assert rows[1][6] == "0x" + receipt_for_ballot(ballots[0], 1).hex()
    assert rows[2][6] == "0x" + receipt_for_ballot(ballots[1], 1).hex()
    assert rows[3][2] == "0"


def test_build_ballot_csv_escapes_commas_in_choice_names():
    results, ballots, _ = _audit_fixture()
    comma = dict(results, choices=["Red, Rover", 'Blue "Rover"'])
    rows = _parse_csv(build_ballot_csv(comma, ballots, 1))
    assert rows[1][3] == "choice 0 (Red, Rover)"
    assert rows[2][3] == 'choice 1 (Blue "Rover")'
    # The raw text quotes the cells, so a spreadsheet reads them back whole.
    assert '"choice 0 (Red, Rover)"' in build_ballot_csv(comma, ballots, 1)


def test_build_ballot_csv_ranked_mode():
    simulated = simulate_election(6, 3, seed=5, election_id=3, mode="ranked")
    results = _simulated_results(simulated, "Ranked council", 3, "ranked", 2)
    rows = _parse_csv(build_ballot_csv(results, simulated["ballots"], 3, mode="ranked"))
    first = simulated["ballots"][0]
    assert rows[1][2] == ">".join(str(c) for c in first["choice"])
    assert rows[1][3].startswith("ranks ")
    assert rows[1][5] == str(pack_ranking(first["choice"]))
    assert rows[1][6] == "0x" + receipt_for_ballot(first, 3, "ranked").hex()


def test_build_ballot_csv_weighted_mode():
    simulated = simulate_election(6, 3, seed=5, election_id=3, mode="weighted")
    results = _simulated_results(simulated, "Weighted council", 3, "weighted", 3)
    rows = _parse_csv(build_ballot_csv(results, simulated["ballots"], 3, mode="weighted"))
    first = simulated["ballots"][0]
    assert rows[1][4] == str(first["weight"])
    assert rows[1][5] == str(bind_choice_weight(first["choice"], first["weight"]))


def test_build_ballot_csv_invalid_ballot_leaves_derived_cells_blank():
    results, ballots, _ = _audit_fixture()
    bad_rank = {
        "nullifier": "0x" + compute_nullifier(0xDEAD, 1).hex(),
        "choice": [0, 0, 1],
    }
    ranked_results = dict(results, choices=["A", "B", "C"])
    ranked_ballots = [
        {"nullifier": b["nullifier"], "choice": [0, 1, 2]} for b in ballots
    ]
    rows = _parse_csv(build_ballot_csv(ranked_results, ranked_ballots + [bad_rank], 1, mode="ranked"))
    assert rows[4][2] == "0>0>1"
    assert rows[4][5] == ""
    assert rows[4][6] == ""
    # An out-of-range integer choice still derives both: the receipt
    # binds the vote data as published; the audit says it did not count.
    bad_choice = dict(ballots[1], choice=99)
    rows = _parse_csv(build_ballot_csv(results, ballots + [bad_choice], 1))
    assert rows[4][5] == "99"
    assert rows[4][6] == "0x" + receipt_for_ballot(bad_choice, 1).hex()


def test_build_results_csv_tallies_and_shares():
    results, ballots, _ = _audit_fixture()
    rows = _parse_csv(build_results_csv(results, ballots, 1))
    assert rows[0] == ["choice_index", "choice", "votes", "share_pct"]
    assert rows[1] == ["0", "Red Rover", "2", "66.67"]
    assert rows[2] == ["1", "Blue Rover", "1", "33.33"]
    assert rows[3] == ["TOTAL", "", "3", "100.00"]


def test_build_results_csv_tampered_export_shows_ballot_figures():
    results, ballots, _ = _audit_fixture()
    tampered = dict(results, tallies=[0, 3], winning_choice=1)
    rows = _parse_csv(build_results_csv(tampered, ballots, 1))
    assert rows[1] == ["0", "Red Rover", "2", "66.67"]
    assert rows[3] == ["TOTAL", "", "3", "100.00"]


def test_build_results_csv_approval_shares_of_tally_total():
    simulated = simulate_election(10, 3, seed=7, election_id=2, mode="approval", turnout=0.8)
    results = _simulated_results(simulated, "Approval council", 2, "approval", 1)
    rows = _parse_csv(build_results_csv(results, simulated["ballots"], 2, mode="approval"))
    votes = [int(row[2]) for row in rows[1:-1]]
    assert votes == simulated["tallies"]
    assert sum(votes) >= simulated["total_votes"]
    assert rows[-1] == ["TOTAL", "", str(sum(votes)), "100.00"]
    # Two-decimal rounding can leave the shares a cent off 100.
    assert abs(sum(float(row[3]) for row in rows[1:-1]) - 100.0) < 0.02


def test_build_results_csv_ranked_borda_points():
    simulated = simulate_election(6, 3, seed=5, election_id=3, mode="ranked")
    results = _simulated_results(simulated, "Ranked council", 3, "ranked", 2)
    rows = _parse_csv(build_results_csv(results, simulated["ballots"], 3, mode="ranked"))
    assert [int(row[2]) for row in rows[1:-1]] == simulated["tallies"]
    assert rows[-1][2] == str(sum(simulated["tallies"]))


def test_build_results_csv_empty_ballots():
    results, _, _ = _audit_fixture()
    rows = _parse_csv(build_results_csv(results, [], 1))
    assert rows[1] == ["0", "Red Rover", "0", "0.00"]
    assert rows[2] == ["1", "Blue Rover", "0", "0.00"]
    assert rows[3] == ["TOTAL", "", "0", "100.00"]


def test_cli_export_csv_full_path(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    out_dir = tmp_path / "csv"
    run = _run_cli(
        "export-csv", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["election_id"] == 1
    assert summary["ballots"] == 3
    assert summary["choices"] == 2
    assert summary["valid"] is True
    assert summary["failed_checks"] == []
    assert summary["files"] == ["ballots.csv", "results.csv", "summary.json"]
    assert summary["status"] == "Finalized"
    on_disk = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert on_disk == summary
    ballots_csv = (out_dir / "ballots.csv").read_text(encoding="utf-8")
    assert ballots_csv.startswith("index,nullifier,choice,choice_label,weight,vote_data,receipt\n")
    assert ballots_csv.count("\n") == 4
    results_csv = (out_dir / "results.csv").read_text(encoding="utf-8")
    assert "0,Red Rover,2,66.67" in results_csv
    assert "TOTAL,,3,100.00" in results_csv


def test_cli_export_csv_archive_path(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    out_dir = tmp_path / "csv"
    run = _run_cli(
        "export-csv", "--archive", str(archive_file),
        "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 0, run.stderr
    summary = json.loads(run.stdout)
    assert summary["valid"] is True
    assert summary["files"] == ["ballots.csv", "results.csv", "summary.json"]
    assert "phantom-vote check" in summary["note"]
    assert (out_dir / "ballots.csv").exists()
    assert (out_dir / "results.csv").exists()
    assert (out_dir / "summary.json").exists()


def test_cli_export_csv_tampered_archive_exits_1_writes_files(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    archive = _archive_fixture()
    archive["election"]["tallies"] = [1, 2]
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(archive), encoding="utf-8")
    out_dir = tmp_path / "csv"
    run = _run_cli(
        "export-csv", "--archive", str(archive_file),
        "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 1
    summary = json.loads(run.stdout)
    assert summary["valid"] is False
    assert "attestation_matches" in summary["failed_checks"]
    # The files still show the ballots' figures, not the tampered export.
    results_csv = (out_dir / "results.csv").read_text(encoding="utf-8")
    assert "0,Red Rover,2,66.67" in results_csv


def test_cli_export_csv_rejects_mixed_or_missing_inputs(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results_path, ballots_path, voters_path, _ = _write_receipt_triple(tmp_path)
    archive_file = tmp_path / "archive.json"
    archive_file.write_text(json.dumps(_archive_fixture()), encoding="utf-8")
    out_dir = tmp_path / "csv"
    run = _run_cli(
        "export-csv", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli(
        "export-csv", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--archive", str(archive_file), "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 2
    run = _run_cli(
        "export-csv", "--results", str(results_path), "--ballots", str(ballots_path),
        "--election-id", "1", "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 2


def test_cli_export_csv_summary_json_cancelled_status(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, ballots, voters = _audit_fixture()
    results = dict(results, cancelled=True)
    results_path = tmp_path / "results.json"
    ballots_path = tmp_path / "ballots.json"
    voters_path = tmp_path / "voters.json"
    results_path.write_text(json.dumps(results), encoding="utf-8")
    ballots_path.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_path), voters)
    out_dir = tmp_path / "csv"
    run = _run_cli(
        "export-csv", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 1
    on_disk = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert on_disk["status"] == "Cancelled"
    assert on_disk["valid"] is False
    assert "finalized" in on_disk["failed_checks"]
    assert "note" not in on_disk


def test_cli_export_csv_summary_json_tampered_triple(tmp_path):
    repo = Path(__file__).resolve().parent.parent
    results, ballots, voters = _audit_fixture()
    results = dict(results, tallies=[0, 3], winning_choice=1)
    results_path = tmp_path / "results.json"
    ballots_path = tmp_path / "ballots.json"
    voters_path = tmp_path / "voters.json"
    results_path.write_text(json.dumps(results), encoding="utf-8")
    ballots_path.write_text(json.dumps({"ballots": ballots}), encoding="utf-8")
    save_voter_set(str(voters_path), voters)
    out_dir = tmp_path / "csv"
    run = _run_cli(
        "export-csv", "--results", str(results_path), "--ballots", str(ballots_path),
        "--voters", str(voters_path), "--election-id", "1",
        "--out-dir", str(out_dir), cwd=repo,
    )
    assert run.returncode == 1
    on_disk = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert on_disk["valid"] is False
    assert "tallies_match" in on_disk["failed_checks"]
    assert "winner_matches" in on_disk["failed_checks"]
    # The CSVs on disk still show the ballots' figures.
    assert "0,Red Rover,2,66.67" in (out_dir / "results.csv").read_text(encoding="utf-8")


def test_csv_fixtures_match_rebuilt_csv():
    fixtures = Path(__file__).resolve().parent / "fixtures"
    results, ballots, _ = _audit_fixture()
    assert build_ballot_csv(results, ballots, 1) == (fixtures / "election-1-ballots.example.csv").read_text(encoding="utf-8")
    assert build_results_csv(results, ballots, 1) == (fixtures / "election-1-results.example.csv").read_text(encoding="utf-8")
