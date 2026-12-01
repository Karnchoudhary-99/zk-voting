// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Merkle} from "../src/Merkle.sol";
import {ZkVotingHandler} from "./ZkVotingHandler.sol";

/// @title ZkVotingInvariants — system-wide invariants for ZK voting
/// @notice Stateful fuzz over the full system (registry, nullifiers,
///   elections, ballots) via `ZkVotingHandler`. Runs 256 sequences of
///   depth 100 with `fail_on_revert = true`, so any unexpected revert
///   fails the run — the handler only issues guarded calls.
///
///   What the invariants pin down:
///   - tally arithmetic: in single-choice elections the tallies sum to
///     totalVotes; in approval elections they sum to between
///     totalVotes and totalVotes * choiceCount, with no single tally
///     above totalVotes — and in ranked elections the tallies are
///     Borda scores: they sum to totalVotes * choiceCount *
///     (choiceCount - 1) / 2, with no single tally above
///     totalVotes * (choiceCount - 1). In weighted elections the
///     tallies are weighted sums: they sum to the total weight cast,
///     with no single tally above it. In every mode totalVotes
///     equals both the spent-nullifier count and the ghost ballot
///     count;
///   - finalization is one-way: finalized tallies never change;
///   - the winner is always the first choice with the highest tally;
///   - the voter registry enumerates exactly the ghost set, in order;
///   - every election's voter root is the snapshot taken at creation,
///     extended only before voting opens by `setElectionVoterRoot`
///     fixes (a fix only ever adds a voter registered after
///     creation, and the ghost leaves track every fix);
///   - every election's on-chain voter root always matches the ghost
///     root, so no root changes once voting has opened;
///   - nullifiers are scoped per election: spending one in election A
///     never marks it spent in election B;
///   - cancellation is terminal: a cancelled election never finalizes
///     and its tally stays frozen at the cancel-time total;
///   - voting windows only move forward: an election's end is never
///     earlier than the end it was created with;
///   - verifier pins: each election's pinned verifier always matches
///     the ghost pin, so no pin changes once voting has opened;
///   - quorums: each election's on-chain quorum always matches the
///     ghost quorum, and a finalized election always met its quorum
///     (finalize reverts while turnout is short).
///   - challenge windows: each election's on-chain challenge period
///     always matches the ghost period, and a finalized election was
///     only finalized at or after `votingEnd + challengePeriod`
///     (finalize reverts while the cooling-off window is open).
///   - turnout stats: each election's declared registered-voter
///     count, its turnout basis points and its live leader with
///     margin always match the ghost state (totals, counts, tallies),
///     so the dashboard views can never disagree with the ballots
///     and declarations that produced them.
///   - multi-winner: every election's on-chain top-k always matches
///     the ghost tallies, for every k from 1 to the choice count, so
///     a council or shortlist read can never disagree with the
///     ballots that produced it.
///   - voting modes: each election's on-chain mode always matches the
///     ghost mode — the mode is fixed at creation and never changes,
///     so a ballot can never be counted under the wrong rules.
///   - election discovery: the paginated id listing is exactly the
///     dense range `1 .. electionsCreated`, in creation order, with
///     pages clamping at the end and an empty page past it.
///   - instant runoff: in every ranked election with ballots the IRV
///     winner is one of the election's choices, it takes at least one
///     and at most as many rounds as there are choices, and the stored
///     ranked ballots are complete (count == totalVotes).
///   - results attestation: every attested election's stored hash is
///     the hash of its finalized result recomputed from the ghost
///     state (mode, voter root, final tallies, total, winner,
///     quorum), so the anchor always matches the result it claims
///     to anchor.
///   - ballot chain: every election's on-chain chain head matches the
///     ghost chain (genesis at creation, one step per ballot with the
///     ballot's fourth public input), so no ballot is ever counted
///     without being chained — the tamper evidence holds.
///   - emergency pause: the contract's on-chain pause flag always
///     matches the ghost flag the handler flips, so the fuzz never
///     casts a ballot the contract would revert on — and no ballot
///     is ever counted while paused.
///   - election cloning: every clone's configuration (choices, voter
///     root, pinned verifier, mode, quorum, challenge period,
///     registered-voter count) always matches its source's, so a
///     re-run starts from exactly the same rules — while its tallies
///     stay independent of the source's.
contract ZkVotingInvariantsTest is Test {
    ZkVotingHandler internal handler;

    function setUp() public {
        handler = new ZkVotingHandler();
        targetContract(address(handler));
    }

    /// @notice Tallies, totals and nullifier counts agree, per election.
    /// @dev Single-choice elections sum exactly to totalVotes (one
    ///   vote per ballot). Approval elections sum to between totalVotes
    ///   and totalVotes * choiceCount, and no single tally can exceed
    ///   totalVotes — one ballot approves each choice at most once.
    ///   Ranked elections sum to totalVotes * choiceCount *
    ///   (choiceCount - 1) / 2 — every ballot hands out
    ///   0 + 1 + ... + (choiceCount - 1) Borda points — and no single
    ///   tally can exceed totalVotes * (choiceCount - 1), the score of
    ///   being ranked first on every ballot. Weighted elections sum to
    ///   the total weight cast, and no single tally can exceed it —
    ///   every ballot adds its own weight to exactly one choice.
    function invariant_talliesMatchNullifiers() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            (uint256[] memory tallies, uint256 total,,) = handler.voting().results(id);
            uint256 sum;
            for (uint256 c = 0; c < tallies.length; ++c) {
                assertEq(tallies[c], handler.ghostTallies(id, c), "tally != ghost tally");
                if (handler.ghostIsRanked(id)) {
                    assertLe(tallies[c], total * (tallies.length - 1), "ranked tally above totalVotes * (choices - 1)");
                } else if (handler.ghostIsWeighted(id)) {
                    assertLe(tallies[c], handler.ghostTotalWeight(id), "weighted tally above total weight cast");
                } else {
                    assertLe(tallies[c], total, "tally above totalVotes");
                }
                sum += tallies[c];
            }
            if (handler.ghostIsRanked(id)) {
                assertEq(
                    sum, total * tallies.length * (tallies.length - 1) / 2, "ranked tallies do not sum to Borda total"
                );
            } else if (handler.ghostIsApproval(id)) {
                assertGe(sum, total, "approval tallies below totalVotes");
                assertLe(sum, total * tallies.length, "approval tallies above totalVotes * choices");
            } else if (handler.ghostIsWeighted(id)) {
                assertEq(sum, handler.ghostTotalWeight(id), "weighted tallies do not sum to total weight cast");
            } else {
                assertEq(sum, total, "tallies do not sum to totalVotes");
            }
            assertEq(total, handler.ghostTotalVotes(id), "totalVotes != ghost total");
            assertEq(total, handler.nullifiers().spentCount(id), "totalVotes != spent nullifiers");
            assertEq(total, handler.ghostSpentCount(id), "totalVotes != ghost spent count");
        }
    }

    /// @notice Finalized elections keep the exact tallies they had at finalize time.
    function invariant_finalizedTalliesImmutable() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            if (!handler.ghostFinalized(id)) continue;
            (uint256[] memory tallies,,, bool finalized) = handler.voting().results(id);
            assertTrue(finalized, "ghost-finalized election not finalized on-chain");
            for (uint256 c = 0; c < tallies.length; ++c) {
                assertEq(tallies[c], handler.ghostFinalTallies(id, c), "finalized tally changed");
            }
        }
    }

    /// @notice The reported winner is the first choice with the highest tally.
    function invariant_winnerIsFirstMax() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            (uint256[] memory tallies,, uint256 winner,) = handler.voting().results(id);
            uint256 best = 0;
            for (uint256 c = 1; c < tallies.length; ++c) {
                if (tallies[c] > tallies[best]) best = c;
            }
            assertEq(winner, best, "winner is not the first max tally");
        }
    }

    /// @notice The registry enumerates exactly the ghost set, in the same order.
    function invariant_registryMatchesGhost() public view {
        uint256 count = handler.registry().registeredCount();
        assertEq(count, handler.registeredListLength(), "registry count != ghost count");
        for (uint256 i = 0; i < count; ++i) {
            bytes32 commitment = handler.registry().commitmentAt(i);
            assertEq(commitment, handler.registeredList(i), "registry order != ghost order");
            assertTrue(handler.registry().isRegistered(commitment), "listed commitment not registered");
            assertTrue(handler.ghostRegistered(commitment), "listed commitment not in ghost set");
        }
    }

    /// @notice Every election's voter root is the snapshot taken at creation.
    /// @dev The snapshot is over the election's leaves: bare commitments
    ///   for single/approval/ranked elections, weighted leaves for
    ///   weighted ones — the handler records the actual root inputs.
    ///   A `setElectionVoterRoot` fix before voting opens appends a
    ///   voter registered after creation to the ghost leaves, so the
    ///   invariant re-verifies the new root from the updated leaves.
    function invariant_voterRootIsCreationSnapshot() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            bytes32[] memory leaves = handler.electionLeafList(id);
            bytes32 expected = Merkle.computeRoot(leaves);
            (,, bytes32 root,,,,,,,) = handler.voting().getElection(id);
            assertEq(root, expected, "voter root != creation snapshot root");
        }
    }

    /// @notice A nullifier spent in one election is unspent in every other.
    function invariant_nullifiersScopedPerElection() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 a = 1; a <= elections; ++a) {
            bytes32[] memory spent = handler.electionSpentNullifiers(a);
            for (uint256 i = 0; i < spent.length; ++i) {
                assertTrue(handler.nullifiers().isSpent(a, spent[i]), "spent nullifier not marked spent");
                assertTrue(handler.ghostSpent(a, spent[i]), "spent nullifier not in ghost set");
                for (uint256 b = 1; b <= elections; ++b) {
                    if (b == a) continue;
                    assertFalse(handler.nullifiers().isSpent(b, spent[i]), "nullifier leaked across elections");
                    assertFalse(handler.ghostSpent(b, spent[i]), "ghost nullifier leaked across elections");
                }
            }
        }
    }

    /// @notice The on-chain election count matches the ghost count.
    function invariant_electionCountMatchesGhost() public view {
        assertEq(handler.voting().electionCount(), handler.electionsCreated(), "election count mismatch");
    }

    /// @notice The paginated id listing is exactly the dense range
    ///   `1 .. electionsCreated`, in creation order — including its
    ///   pages: a head page and a clamped tail page cover the same
    ///   ids, and a page past the end is empty.
    function invariant_electionIdsMatchGhost() public view {
        uint256 elections = handler.electionsCreated();
        uint256[] memory listed = handler.voting().getElectionIds(0, elections);
        assertEq(listed.length, elections, "listed count mismatch");
        for (uint256 i = 0; i < elections; ++i) {
            assertEq(listed[i], i + 1, "listed id mismatch");
        }
        uint256 half = elections / 2;
        uint256[] memory head = handler.voting().getElectionIds(0, half);
        assertEq(head.length, half, "head page length mismatch");
        uint256[] memory tail = handler.voting().getElectionIds(half, elections);
        assertEq(tail.length, elections - half, "tail page length mismatch");
        for (uint256 i = 0; i < tail.length; ++i) {
            assertEq(tail[i], half + 1 + i, "tail page id mismatch");
        }
        assertEq(handler.voting().getElectionIds(elections, 10).length, 0, "past-end page not empty");
    }

    /// @notice A cancelled election never finalizes and its tally stays frozen.
    function invariant_cancelledElectionsFrozen() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            if (!handler.ghostCancelled(id)) continue;
            (, uint256 total,, bool finalized) = handler.voting().results(id);
            assertFalse(finalized, "cancelled election finalized");
            assertEq(total, handler.ghostCancelledTotalVotes(id), "cancelled tally changed");
        }
    }

    /// @notice Voting windows only ever move forward from creation.
    function invariant_votingEndOnlyMovesForward() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            (,,,,, uint256 end,,,,) = handler.voting().getElection(id);
            assertGe(end, handler.ghostCreatedEnd(id), "voting end moved earlier");
            assertEq(end, handler.electionVotingEnd(id), "on-chain end != ghost end");
        }
    }

    /// @notice Every election's pinned verifier matches the ghost pin.
    /// @dev The pin is set at creation and may only change before the
    ///   window opens, so the ghost tracks every legal change; any
    ///   drift means the contract changed a pin it should have frozen.
    function invariant_electionVerifierMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            assertEq(
                address(handler.voting().electionVerifier(id)),
                handler.ghostElectionVerifier(id),
                "on-chain verifier != ghost pin"
            );
        }
    }

    /// @notice Every election's on-chain voter root matches the ghost root.
    /// @dev The root is set at creation and may only change before the
    ///   window opens via `setElectionVoterRoot`, so the ghost tracks
    ///   every legal change; any drift means the contract changed a
    ///   root it should have frozen.
    function invariant_electionVoterRootMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            (,, bytes32 root,,,,,,,) = handler.voting().getElection(id);
            assertEq(root, handler.ghostVoterRoot(id), "on-chain voter root != ghost root");
        }
    }

    /// @notice Every election's on-chain quorum matches the ghost quorum.
    /// @dev The quorum is 0 at creation and may only change before the
    ///   window opens, so the ghost tracks every legal change; any
    ///   drift means the contract changed a quorum it should have frozen.
    function invariant_quorumMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            assertEq(handler.voting().quorumOf(id), handler.ghostQuorum(id), "on-chain quorum != ghost quorum");
        }
    }

    /// @notice Every election's on-chain challenge period matches the ghost period.
    /// @dev The period is 0 at creation and may only change before the
    ///   window opens, so the ghost tracks every legal change; any
    ///   drift means the contract changed a period it should have frozen.
    function invariant_challengePeriodMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            assertEq(
                handler.voting().challengePeriodOf(id),
                handler.ghostChallengePeriod(id),
                "on-chain challenge period != ghost challenge period"
            );
        }
    }

    /// @notice Every election's on-chain registered-voter count matches the ghost count.
    /// @dev The count is 0 at creation and may only change before the
    ///   window opens, so the ghost tracks every legal change; any
    ///   drift means the contract changed a count it should have frozen.
    function invariant_registeredVoterCountMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            assertEq(
                handler.voting().registeredVoterCountOf(id),
                handler.ghostRegisteredVoterCount(id),
                "on-chain registered-voter count != ghost count"
            );
        }
    }

    /// @notice Every election's on-chain turnout matches the ghost state.
    /// @dev `turnoutOf` reports the ghost total, the ghost declared
    ///   count, and the basis points recomputed from them (0 when the
    ///   count is undeclared, rounding down like the contract) — a
    ///   mismatch means the view reads different state than the
    ///   ballots and declarations actually produced.
    function invariant_turnoutMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            (uint256 total, uint256 registered, uint256 bps) = handler.voting().turnoutOf(id);
            uint256 ghostTotal = handler.ghostTotalVotes(id);
            uint256 ghostRegistered = handler.ghostRegisteredVoterCount(id);
            assertEq(total, ghostTotal, "turnout total != ghost total votes");
            assertEq(registered, ghostRegistered, "turnout registered != ghost count");
            uint256 expectedBps = ghostRegistered == 0 ? 0 : (ghostTotal * 10000) / ghostRegistered;
            assertEq(bps, expectedBps, "turnout bps != ghost recomputation");
        }
    }

    /// @notice Every election's on-chain leader matches the ghost tallies.
    /// @dev The leader is the first choice with the highest ghost
    ///   tally (ties go to the earliest, like `results`), the
    ///   runner-up is the highest tally among the rest, and the
    ///   margin is the gap — in every mode, since the view reads the
    ///   same tallies the fuzz already pins down.
    function invariant_leaderMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            uint256 n = handler.ghostChoiceCount(id);
            uint256 leader;
            uint256 leaderVotes;
            for (uint256 i = 0; i < n; ++i) {
                uint256 tally = handler.ghostTallies(id, i);
                if (tally > leaderVotes) {
                    leaderVotes = tally;
                    leader = i;
                }
            }
            uint256 runnerUp;
            for (uint256 i = 0; i < n; ++i) {
                if (i == leader) continue;
                uint256 tally = handler.ghostTallies(id, i);
                if (tally > runnerUp) runnerUp = tally;
            }
            (uint256 onLeader, uint256 onLeaderVotes, uint256 onRunnerUp, uint256 onMargin) =
                handler.voting().leaderOf(id);
            assertEq(onLeader, leader, "leader != ghost first-max choice");
            assertEq(onLeaderVotes, leaderVotes, "leader votes != ghost max tally");
            assertEq(onRunnerUp, runnerUp, "runner-up != ghost second tally");
            assertEq(onMargin, leaderVotes - runnerUp, "margin != ghost gap");
        }
    }

    /// @notice Every election's on-chain top-k matches the ghost tallies.
    /// @dev For every election and every k from 1 to the choice count,
    ///   the winners are the k highest ghost tallies in rank order
    ///   (ties to the earliest choice, like `leaderOf`), and the votes
    ///   are those tallies — in every mode, since the view reads the
    ///   same tallies the fuzz already pins down.
    function invariant_topWinnersMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            uint256 n = handler.ghostChoiceCount(id);
            for (uint256 k = 1; k <= n; ++k) {
                (uint256[] memory winners, uint256[] memory votes) = handler.voting().topWinners(id, k);
                // Expected ranking from the ghost tallies: the same
                // selection the view performs, recomputed here.
                bool[] memory taken = new bool[](n);
                for (uint256 slot = 0; slot < k; ++slot) {
                    uint256 best = n;
                    for (uint256 i = 0; i < n; ++i) {
                        if (taken[i]) continue;
                        if (best == n || handler.ghostTallies(id, i) > handler.ghostTallies(id, best)) best = i;
                    }
                    taken[best] = true;
                    assertEq(winners[slot], best, "top-k winner != ghost rank");
                    assertEq(votes[slot], handler.ghostTallies(id, best), "top-k votes != ghost tally");
                }
            }
        }
    }

    /// @notice Every election's on-chain mode matches the ghost mode.
    /// @dev The mode is fixed at creation and the contract exposes no
    ///   way to change it, so any drift means a ballot was counted
    ///   under the wrong rules.
    function invariant_votingModeMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            uint256 expected =
                handler.ghostIsWeighted(id) ? 3 : handler.ghostIsRanked(id) ? 2 : handler.ghostIsApproval(id) ? 1 : 0;
            assertEq(uint256(handler.voting().electionMode(id)), expected, "on-chain mode != ghost mode");
        }
    }

    /// @notice A finalized election always met its quorum.
    /// @dev `finalize` reverts while `totalVotes < quorum`, so the
    ///   only way an election finalizes is with turnout at or above
    ///   its quorum (a zero quorum is always met).
    function invariant_finalizedElectionsMetQuorum() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            if (!handler.ghostFinalized(id)) continue;
            assertGe(handler.ghostTotalVotes(id), handler.ghostQuorum(id), "finalized election below quorum");
            assertTrue(handler.voting().quorumMet(id), "finalized election reports quorum unmet");
        }
    }

    /// @notice A finalized election waited out its challenge window.
    /// @dev `finalize` reverts while `block.timestamp < votingEnd +
    ///   challengePeriod`, so the only way an election finalizes is
    ///   at or after that time — the handler records the finalize
    ///   timestamp in the ghost, and this invariant checks it against
    ///   the election's (possibly extended) end plus its period.
    function invariant_finalizedElectionsWaitedChallengeWindow() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            if (!handler.ghostFinalized(id)) continue;
            assertGe(
                handler.ghostFinalizedAt(id),
                handler.electionVotingEnd(id) + handler.ghostChallengePeriod(id),
                "finalized election did not wait out its challenge window"
            );
        }
    }

    /// @notice The instant-runoff winner of every ranked election with
    ///   ballots is a real choice, and the stored ballots are complete.
    /// @dev `irvWinner` eliminates one choice per round until a
    ///   majority or a last survivor, so a valid winner must be one of
    ///   the election's choices; and `rankedBallotCount` must equal
    ///   `totalVotes`, or a ballot was dropped from the replay record.
    function invariant_irvWinnerIsValidChoice() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            if (!handler.ghostIsRanked(id)) continue;
            assertEq(
                handler.voting().rankedBallotCount(id),
                handler.ghostTotalVotes(id),
                "stored ranked ballots != totalVotes"
            );
            if (handler.ghostTotalVotes(id) == 0) continue;
            (uint256 winner, uint256 rounds) = handler.voting().irvWinner(id);
            assertLt(winner, handler.ghostChoiceCount(id), "IRV winner is not a choice");
            assertGe(rounds, 1, "IRV ran zero rounds");
            assertLe(rounds, handler.ghostChoiceCount(id), "IRV ran more rounds than choices");
        }
    }

    /// @notice Every attested election's stored hash is the hash of
    ///   its finalized result, recomputed from the ghost state.
    /// @dev The attestation binds the mode, voter root, final tallies,
    ///   total votes, winner and quorum — so a stored hash that does
    ///   not match the ghost recomputation means the anchor drifted
    ///   from the result it claims to anchor. The winner is the
    ///   first choice with the highest finalized tally, exactly like
    ///   `ZkVoting.finalize`.
    function invariant_attestationMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            if (!handler.ghostAttested(id)) continue;
            uint256 choiceCount = handler.ghostChoiceCount(id);
            uint256[] memory tallies = new uint256[](choiceCount);
            uint256 winner = 0;
            for (uint256 c = 0; c < choiceCount; ++c) {
                tallies[c] = handler.ghostFinalTallies(id, c);
                if (tallies[c] > tallies[winner]) winner = c;
            }
            uint8 mode = 0;
            if (handler.ghostIsApproval(id)) mode = 1;
            else if (handler.ghostIsRanked(id)) mode = 2;
            else if (handler.ghostIsWeighted(id)) mode = 3;
            bytes32 expected = handler.voting()
                .computeAttestationHash(
                    id,
                    mode,
                    handler.ghostVoterRoot(id),
                    tallies,
                    handler.ghostTotalVotes(id),
                    winner,
                    handler.ghostQuorum(id)
                );
            assertEq(handler.voting().attestationOf(id), expected, "attestation != ghost result hash");
        }
    }

    /// @notice Every election's ballot-chain head matches the ghost
    ///   chain recomputed from the ballots the handler cast, in cast
    ///   order — genesis at creation, one step per ballot.
    /// @dev The ghost steps with the same vote data the contract
    ///   chains (choice, approval bitmask, packed ranking, or bound
    ///   choice-weight value), so a head that drifts means a ballot
    ///   was counted without being chained, or chained with the wrong
    ///   data — the tamper evidence itself would be broken.
    function invariant_ballotChainMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            assertEq(
                handler.voting().ballotChainHeadOf(id),
                handler.ghostBallotChainHead(id),
                "ballot chain head != ghost chain head"
            );
        }
    }

    /// @notice Every clone's configuration matches what its source
    ///   held at clone time.
    /// @dev The clone copies choices, voter root, pinned verifier,
    ///   mode, quorum and challenge period — but only at the moment of
    ///   cloning. Either election may change its own quorum, root,
    ///   verifier or challenge period afterwards (before its window
    ///   opens), so comparing the clone against the source's *live*
    ///   values would be wrong: a `setQuorum` on the source after
    ///   cloning must not fail the run. The handler therefore
    ///   snapshots the source's config at clone time, and this
    ///   invariant compares the clone's on-chain config against the
    ///   snapshot (the mutators keep the snapshot in step when the
    ///   clone itself is the one changed). Choices and mode can never
    ///   change, so those are compared live.
    ///   Tallies are deliberately not compared here: the clone
    ///   starts empty and its votes are its own (the tally invariant
    ///   already pins those).
    function invariant_cloneMatchesSource() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            uint256 source = handler.cloneSourceOf(id);
            if (source == 0) continue;
            assertEq(handler.ghostIsApproval(id), handler.ghostIsApproval(source), "clone approval mode drifted");
            assertEq(handler.ghostIsRanked(id), handler.ghostIsRanked(source), "clone ranked mode drifted");
            assertEq(handler.ghostIsWeighted(id), handler.ghostIsWeighted(source), "clone weighted mode drifted");
            assertEq(handler.ghostChoiceCount(id), handler.ghostChoiceCount(source), "clone choice count drifted");
            (, string[] memory cloneChoices,,,,,,,,) = handler.voting().getElection(id);
            (, string[] memory sourceChoices,,,,,,,,) = handler.voting().getElection(source);
            for (uint256 i = 0; i < sourceChoices.length; ++i) {
                assertEq(cloneChoices[i], sourceChoices[i], "clone choice text drifted");
            }
            assertEq(
                handler.voting().quorumOf(id), handler.cloneQuorumSnapshot(id), "clone quorum != quorum at clone time"
            );
            assertEq(
                handler.voting().challengePeriodOf(id),
                handler.cloneChallengeSnapshot(id),
                "clone challenge period != period at clone time"
            );
            assertEq(
                handler.voting().registeredVoterCountOf(id),
                handler.cloneRegisteredCountSnapshot(id),
                "clone registered-voter count != count at clone time"
            );
            (,, bytes32 cloneRoot,,,,,,,) = handler.voting().getElection(id);
            assertEq(cloneRoot, handler.cloneRootSnapshot(id), "clone voter root != root at clone time");
            assertEq(
                address(handler.voting().electionVerifier(id)),
                handler.cloneVerifierSnapshot(id),
                "clone verifier != verifier at clone time"
            );
        }
    }

    /// @notice The on-chain pause flag always matches the ghost flag.
    /// @dev The handler flips the flag with `togglePause` and every
    ///   cast action no-ops while it is set, so the fuzz only ever
    ///   casts when the contract accepts ballots — a mismatch would
    ///   mean a ballot was counted during a pause, or the fuzz
    ///   skipped ballots the contract would have accepted.
    function invariant_pausedStateMatchesGhost() public view {
        assertEq(handler.voting().paused(), handler.ghostPaused(), "paused flag != ghost paused flag");
    }

    /// @notice Every delegation on-chain matches the ghost record.
    /// @dev The handler only ever delegates between pooled identities,
    ///   so iterating the 8 pool nullifiers per election covers every
    ///   delegation the fuzz could have created — including revoked
    ///   ones, which read back as zero on both sides.
    function invariant_delegationMatchesGhost() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            for (uint256 i = 0; i < handler.IDENTITY_COUNT(); ++i) {
                bytes32 nullifier = handler.identityNullifier(i, id);
                assertEq(
                    handler.voting().delegationOf(id, nullifier),
                    handler.ghostDelegation(id, nullifier),
                    "delegation != ghost delegation"
                );
                assertEq(
                    handler.voting().delegationRedeemed(id, nullifier),
                    handler.ghostDelegationRedeemed(id, nullifier),
                    "delegation redeemed != ghost redeemed"
                );
            }
        }
    }

    /// @notice A redeemed delegation's nullifier is spent — on-chain
    ///   and in the ghost — so the delegator can neither vote directly
    ///   nor be redeemed a second time.
    function invariant_redeemedDelegationsAreSpent() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            for (uint256 i = 0; i < handler.IDENTITY_COUNT(); ++i) {
                bytes32 nullifier = handler.identityNullifier(i, id);
                if (!handler.ghostDelegationRedeemed(id, nullifier)) continue;
                assertTrue(handler.ghostSpent(id, nullifier), "redeemed delegation not spent in ghost");
                assertTrue(handler.nullifiers().isSpent(id, nullifier), "redeemed delegation not spent on-chain");
            }
        }
    }

    /// @notice A live (unredeemed) delegation spends nothing: the
    ///   delegator keeps their vote until the delegate redeems it or
    ///   they revoke it, so the nullifier must still be unspent.
    function invariant_liveDelegationsAreUnspent() public view {
        uint256 elections = handler.electionsCreated();
        for (uint256 id = 1; id <= elections; ++id) {
            for (uint256 i = 0; i < handler.IDENTITY_COUNT(); ++i) {
                bytes32 nullifier = handler.identityNullifier(i, id);
                if (handler.ghostDelegation(id, nullifier) == bytes32(0)) continue;
                if (handler.ghostDelegationRedeemed(id, nullifier)) continue;
                assertFalse(handler.ghostSpent(id, nullifier), "live delegation spent in ghost");
                assertFalse(handler.nullifiers().isSpent(id, nullifier), "live delegation spent on-chain");
            }
        }
    }
}
