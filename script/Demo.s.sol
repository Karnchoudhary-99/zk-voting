// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title Demo — end-to-end private voting flow
/// @notice Walks the full voting flow with three sample voters:
///   1. each voter derives a commitment from secret + nullifier secret
///      (secrets never leave this script — only commitments go on-chain);
///   2. the authority batch-registers the three commitments and builds
///      the voter root over them;
///   3. the authority creates an election ("Best Mars Rover") with that
///      root, opening in an hour, and sets a quorum of 2 ballots;
///   4. voter 1 casts a ballot with the election-1 nullifier — the proof
///      is accepted by the MockVerifier (a test double; the real
///      Groth16 verifier needs the circuit's trusted-setup key);
///   5. voter 1 tries to vote again — the same nullifier is rejected;
///   6. voter 2 votes for the other choice, the window closes, the
///      election is finalized (turnout 2 meets the quorum of 2), and
///      the tally is printed.
///   7. an approval election ("Best Mars Rover — approval") runs the
///      same three voters through `castApprovalVote`: voter 1 approves
///      Red + Green, voter 2 approves Blue + Green, and Green wins
///      with 2 approvals from 2 ballots.
///   8. a ranked election ("Best Mars Rover — ranked") runs the same
///      three voters through `castRankedVote`: voter 1 ranks Blue >
///      Green > Red, voter 2 ranks Green > Blue > Red, voter 3 ranks
///      Red > Blue > Green, and Blue wins with 4 Borda points from
///      3 ballots.
///   9. a weighted election ("Best Mars Rover — weighted") runs the
///      same three voters through `castWeightedVote` with weights
///      3, 2 and 1: voter 1 (weight 3) votes Red, voter 2 (weight 2)
///      votes Blue, voter 3 (weight 1) votes Red, and Red wins with
///      4 weighted votes from 3 ballots — the heavy voter's single
///      ballot outweighs the two lighter ones' split.
///   10. a voter-root fix: a fifth election is created from a stale
///      two-voter root, the authority fixes it to the full
///      three-voter root with `setElectionVoterRoot` before it
///      opens, and the voter the stale root left out casts a ballot
///      — Red wins 1-0 from that single ballot.
///   11. instant runoff: two more voters register, and a sixth
///      election runs five ranked ballots — Red > Blue > Green x2,
///      Blue > Green > Red x2, Green > Red > Blue x1. Borda gives
///      the win to Blue with 6 points, but instant runoff eliminates
///      Green in round 1 and Red wins 3-2 in round 2, so the demo
///      prints both winners side by side.
///   12. results attestation: the first election (finalized in step
///      6) is anchored on-chain with `attestResults`, and the stored
///      hash is checked against the hash recomputed from the chain's
///      own reads — the same check the off-chain auditor runs
///      against the export.
///   13. ballot chain: a seventh election runs two ballots, and the
///      chain head is checked against a recomputation from the
///      pure helpers — genesis, then one step per ballot — the same
///      check the off-chain auditor runs against the export's
///      `ballot_chain_head` field.
///   14. emergency pause: an eighth election opens, the authority
///      pauses ballot casting, a ballot attempted while paused is
///      rejected (and spends no nullifier), unpause resumes voting,
///      and the same voter casts the ballot — Red wins 1-0.
///   15. election cloning: the first election (finalized in step 6)
///      is cloned into a ninth election with a new window — same
///      choices, voter root, verifier and quorum of 2, but zero
///      tallies and its own ballot-chain genesis. Two voters cast
///      again (their nullifiers are per-election, so the ballots
///      they already cast in election 1 do not block them), the
///      clone finalizes 1-1 with Red winning the tie, and election
///      1's tally is untouched — the re-run never inherited its
///      source's votes.
///   16. election discovery: the nine elections the demo created are
///      listed back with `getElectionIds` — the full list, a clamped
///      tail page, and an empty page past the end — and one row per
///      election (title, mode, finalized, total votes) is printed,
///      the same listing `script/ListElections.s.sol` prints for an
///      operator against a deployed contract.
///   17. challenge window: a tenth election carries a 1-day challenge
///      period — two ballots are cast (Red and Blue), the window
///      closes, and `finalize` is rejected while the cooling-off
///      window is open. Once the window passes, the election
///      finalizes 1-1 with Red winning the tie — the same delay
///      `script/SetChallengePeriod.s.sol` sets for an operator.
///   18. turnout stats: an eleventh election declares its 3-voter
///      set with `setRegisteredVoterCount`, two voters cast (Red
///      and Blue), and the election finalizes 1-1 with Red winning
///      the tie. `turnoutOf` reports 2 of 3 (6666 bps) and
///      `leaderOf` reports Red ahead by 0 — the same stats
///      `tools/voter_tool.py stats` prints from the export.
///   19. vote delegation: a twelfth election runs four voters —
///      voters 2 and 4 lend their votes to voter 1, voter 3 lends
///      theirs and then revokes it to vote Blue directly instead,
///      voter 2's direct ballot is rejected while the loan stands,
///      and voter 1 redeems both delegations in one ballot for Red.
///      The election finalizes Red 3, Blue 1 from 4 ballots, and
///      the ballot chain is checked against a recomputation from
///      the pure helpers, delegated ballots included.
///   20. multi-winner top-k: a thirteenth election elects a 3-seat
///      council from five candidates by approval ballot — Deimos
///      takes 3 approvals, Ares and Phobos 2 each — and `topWinners`
///      names the three seats in rank order, live before
///      finalization and again after it.
///
///   Usage (simulation, no broadcast):
///     forge script script/Demo.s.sol
contract Demo is Script {
    uint256 internal constant ELECTION_ID = 1;
    uint256 internal constant APPROVAL_ELECTION_ID = 2;
    uint256 internal constant RANKED_ELECTION_ID = 3;
    uint256 internal constant WEIGHTED_ELECTION_ID = 4;
    uint256 internal constant ROOT_FIX_ELECTION_ID = 5;
    uint256 internal constant IRV_ELECTION_ID = 6;
    uint256 internal constant BALLOT_CHAIN_ELECTION_ID = 7;
    uint256 internal constant PAUSE_ELECTION_ID = 8;
    uint256 internal constant CLONE_ELECTION_ID = 9;
    uint256 internal constant CHALLENGE_ELECTION_ID = 10;
    uint256 internal constant STATS_ELECTION_ID = 11;
    uint256 internal constant DELEGATION_ELECTION_ID = 12;
    uint256 internal constant TOP_WINNERS_ELECTION_ID = 13;

    uint256[2] internal proofA = [uint256(1), uint256(2)];
    uint256[2][2] internal proofB = [
        [
            10857046999023057135944570762232829481370756359578518086990519993285655852781,
            11559732032986387107991004021392285783925812861821192530917403151452391805634
        ],
        [
            8495653923123431417604973247489272438418190587263600148770280649306958101930,
            4082367875863433681332203403145435568316851327593401208105741076214120093531
        ]
    ];
    uint256[2] internal proofC = [uint256(1), uint256(2)];

    function run() external {
        vm.startBroadcast();

        VoterRegistry registry = new VoterRegistry();
        NullifierRegistry nullifiers = new NullifierRegistry();
        MockVerifier verifier = new MockVerifier();
        ZkVoting voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));

        // Three sample voters. In production each voter generates these
        // secrets locally and only ever shares the commitment.
        bytes32[] memory commitments = new bytes32[](3);
        commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        registry.registerBatch(commitments);
        console.log("registered voters:     ", registry.registeredCount());

        bytes32 voterRoot = Merkle.computeRoot(commitments);

        string[] memory choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
        uint256 electionId = voting.createElection(
            "Best Mars Rover",
            choices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("election created:      ", electionId);

        // A quorum of 2: the election only counts if at least two of
        // the three voters show up. Set before the window opens —
        // after that the bar is frozen.
        voting.setQuorum(ELECTION_ID, 2);
        console.log("quorum set:            ", voting.quorumOf(ELECTION_ID));

        // The window opens in an hour.
        vm.warp(block.timestamp + 1 hours + 1);

        // Voter 1's ballot: the nullifier for election 1. It reveals
        // nothing about which of the three commitments voted.
        bytes32 nullifier1 = Identity.computeNullifier(0xB001, ELECTION_ID);
        voting.castVote(ELECTION_ID, nullifier1, 0, proofA, proofB, proofC);
        console.log("ballots in election 1: ", nullifiers.spentCount(ELECTION_ID));

        // Voter 1 votes again with the same identity: same nullifier.
        try voting.castVote(ELECTION_ID, nullifier1, 1, proofA, proofB, proofC) {
            console.log("ERROR: double vote was accepted");
        } catch {
            console.log("double vote rejected:  nullifier already spent");
        }

        // Voter 2 votes for the other choice.
        bytes32 nullifier2 = Identity.computeNullifier(0xB002, ELECTION_ID);
        voting.castVote(ELECTION_ID, nullifier2, 1, proofA, proofB, proofC);
        console.log("ballots in election 1: ", nullifiers.spentCount(ELECTION_ID));

        // Close the window and finalize: 2 ballots meet the quorum of 2.
        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(ELECTION_ID);
        console.log("final tally Red Rover: ", tallies[0]);
        console.log("final tally Blue Rover:", tallies[1]);
        console.log("total votes:           ", total);
        console.log("quorum met:            ", voting.quorumMet(ELECTION_ID));
        console.log("winning choice:        ", winner);
        console.log("finalized:             ", finalized);

        // Approval election over the same voters: each ballot approves
        // a subset of the choices, carried as a bitmask (bit 0 = Red,
        // bit 1 = Blue, bit 2 = Green). The same nullifier rules apply
        // — one ballot per identity per election.
        _approvalDemo(voting, nullifiers, voterRoot);

        // Ranked election over the same voters: each ballot ranks all
        // three choices, and the tallies are Borda scores.
        _rankedDemo(voting, nullifiers, voterRoot);

        // Weighted election over the same voters: each ballot counts
        // at its weight, and the tallies are weighted sums.
        _weightedDemo(voting, nullifiers);

        // Voter-root fix: an election created from a stale root gets
        // corrected before it opens, and the left-out voter votes.
        _rootFixDemo(voting, nullifiers, voterRoot);

        // Instant runoff: five ranked ballots where Borda and IRV
        // disagree — the finalized winner is Borda's, IRV is the
        // second opinion printed next to it.
        _irvDemo(voting, nullifiers);

        // Results attestation: anchor the first election's finalized
        // result on-chain and check the anchor against a recomputation
        // from the chain's own reads.
        _attestationDemo(voting);

        // Ballot chain: two ballots extend the chain, and the head is
        // checked against a recomputation from the pure helpers.
        _ballotChainDemo(voting, nullifiers, voterRoot);

        // Emergency pause: a ballot attempted while paused is
        // rejected, and the same voter votes once voting resumes.
        _pauseDemo(voting, nullifiers, voterRoot);

        // Election cloning: the first election is re-run as a ninth
        // election with the same rules but a fresh tally.
        _cloneDemo(voting, nullifiers);
        _discoveryDemo(voting);

        // Challenge window: a tenth election finalizes only after its
        // 1-day cooling-off delay has passed.
        _challengeDemo(voting, nullifiers, voterRoot);

        // Turnout stats: an eleventh election declares its voter
        // count, runs two ballots, and reports turnout + leader.
        _turnoutDemo(voting, nullifiers, voterRoot);

        // Vote delegation: a twelfth election runs four voters —
        // two lend their votes to voter 1, one revokes and votes
        // directly, and voter 1 redeems both loans in one ballot.
        _delegationDemo(voting, nullifiers);

        // Multi-winner top-k: a thirteenth election elects a 3-seat
        // council from five candidates by approval ballot.
        _topWinnersDemo(voting, nullifiers, voterRoot);

        vm.stopBroadcast();
    }

    /// @notice Approval-election half of the demo, split out so the
    ///   stack stays shallow (run() already holds the first election's
    ///   locals): voter 1 approves Red + Green, voter 2 approves Blue
    ///   + Green, and Green wins with 2 approvals from 2 ballots.
    function _approvalDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory approvalChoices = new string[](3);
        approvalChoices[0] = "Red Rover";
        approvalChoices[1] = "Blue Rover";
        approvalChoices[2] = "Green Rover";
        uint256 approvalId = voting.createApprovalElection(
            "Best Mars Rover - approval",
            approvalChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 hours
        );
        console.log("approval election:     ", approvalId);
        require(
            voting.electionMode(approvalId) == ZkVoting.VotingMode.Approval, "demo: approval election not approval mode"
        );

        // Voter 1 approves Red + Green (bits 0 and 2 = 5).
        bytes32 approvalNullifier1 = Identity.computeNullifier(0xB001, APPROVAL_ELECTION_ID);
        voting.castApprovalVote(APPROVAL_ELECTION_ID, approvalNullifier1, 5, proofA, proofB, proofC);
        // Voter 2 approves Blue + Green (bits 1 and 2 = 6).
        bytes32 approvalNullifier2 = Identity.computeNullifier(0xB002, APPROVAL_ELECTION_ID);
        voting.castApprovalVote(APPROVAL_ELECTION_ID, approvalNullifier2, 6, proofA, proofB, proofC);
        console.log("approval ballots:      ", nullifiers.spentCount(APPROVAL_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(APPROVAL_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(APPROVAL_ELECTION_ID);
        console.log("approval tally Red:    ", tallies[0]);
        console.log("approval tally Blue:   ", tallies[1]);
        console.log("approval tally Green:  ", tallies[2]);
        console.log("approval total votes:  ", total);
        console.log("approval winner:       ", winner);
        console.log("approval finalized:    ", finalized);
    }

    /// @notice Ranked-election half of the demo, split out for the same
    ///   stack reason as `_approvalDemo`: voter 1 ranks Blue > Green >
    ///   Red, voter 2 ranks Green > Blue > Red, voter 3 ranks Red >
    ///   Blue > Green, and Blue wins with 4 Borda points from 3 ballots
    ///   (Red 2, Green 3 — each ballot hands out 2 + 1 + 0 = 3 points).
    function _rankedDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory rankedChoices = new string[](3);
        rankedChoices[0] = "Red Rover";
        rankedChoices[1] = "Blue Rover";
        rankedChoices[2] = "Green Rover";
        uint256 rankedId = voting.createRankedElection(
            "Best Mars Rover - ranked",
            rankedChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 hours
        );
        console.log("ranked election:       ", rankedId);
        require(voting.electionMode(rankedId) == ZkVoting.VotingMode.Ranked, "demo: ranked election not ranked mode");

        uint256[] memory ranking1 = new uint256[](3);
        ranking1[0] = 1;
        ranking1[1] = 2;
        ranking1[2] = 0;
        bytes32 rankedNullifier1 = Identity.computeNullifier(0xB001, RANKED_ELECTION_ID);
        voting.castRankedVote(RANKED_ELECTION_ID, rankedNullifier1, ranking1, proofA, proofB, proofC);

        uint256[] memory ranking2 = new uint256[](3);
        ranking2[0] = 2;
        ranking2[1] = 1;
        ranking2[2] = 0;
        bytes32 rankedNullifier2 = Identity.computeNullifier(0xB002, RANKED_ELECTION_ID);
        voting.castRankedVote(RANKED_ELECTION_ID, rankedNullifier2, ranking2, proofA, proofB, proofC);

        uint256[] memory ranking3 = new uint256[](3);
        ranking3[0] = 0;
        ranking3[1] = 1;
        ranking3[2] = 2;
        bytes32 rankedNullifier3 = Identity.computeNullifier(0xB003, RANKED_ELECTION_ID);
        voting.castRankedVote(RANKED_ELECTION_ID, rankedNullifier3, ranking3, proofA, proofB, proofC);
        console.log("ranked ballots:        ", nullifiers.spentCount(RANKED_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(RANKED_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(RANKED_ELECTION_ID);
        console.log("ranked tally Red:      ", tallies[0]);
        console.log("ranked tally Blue:     ", tallies[1]);
        console.log("ranked tally Green:    ", tallies[2]);
        console.log("ranked total votes:    ", total);
        console.log("ranked winner:         ", winner);
        console.log("ranked finalized:      ", finalized);
    }

    /// @notice Weighted-election half of the demo, split out for the same
    ///   stack reason as `_approvalDemo`: the same three voters vote
    ///   with weights 3, 2 and 1. The voter root is over weighted
    ///   leaves (keccak256 of commitment and weight), not the bare
    ///   commitments. Voter 1 (weight 3) votes Red, voter 2 (weight 2)
    ///   votes Blue, voter 3 (weight 1) votes Red: Red wins with 4
    ///   weighted votes from 3 ballots, and the quorum still counts
    ///   the 3 ballots, not the 6 units of weight.
    function _weightedDemo(ZkVoting voting, NullifierRegistry nullifiers) internal {
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xA11CE, 0xB001), 3);
        leaves[1] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xB0B5, 0xB002), 2);
        leaves[2] = Identity.computeWeightedLeaf(Identity.computeCommitment(0xCAFE, 0xB003), 1);
        bytes32 weightedRoot = Merkle.computeRoot(leaves);

        string[] memory weightedChoices = new string[](2);
        weightedChoices[0] = "Red Rover";
        weightedChoices[1] = "Blue Rover";
        uint256 weightedId = voting.createWeightedElection(
            "Best Mars Rover - weighted",
            weightedChoices,
            weightedRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 hours
        );
        console.log("weighted election:     ", weightedId);
        require(
            voting.electionMode(weightedId) == ZkVoting.VotingMode.Weighted, "demo: weighted election not weighted mode"
        );

        bytes32 weightedNullifier1 = Identity.computeNullifier(0xB001, WEIGHTED_ELECTION_ID);
        voting.castWeightedVote(WEIGHTED_ELECTION_ID, weightedNullifier1, 0, 3, proofA, proofB, proofC);
        bytes32 weightedNullifier2 = Identity.computeNullifier(0xB002, WEIGHTED_ELECTION_ID);
        voting.castWeightedVote(WEIGHTED_ELECTION_ID, weightedNullifier2, 1, 2, proofA, proofB, proofC);
        bytes32 weightedNullifier3 = Identity.computeNullifier(0xB003, WEIGHTED_ELECTION_ID);
        voting.castWeightedVote(WEIGHTED_ELECTION_ID, weightedNullifier3, 0, 1, proofA, proofB, proofC);
        console.log("weighted ballots:      ", nullifiers.spentCount(WEIGHTED_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(WEIGHTED_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(WEIGHTED_ELECTION_ID);
        console.log("weighted tally Red:    ", tallies[0]);
        console.log("weighted tally Blue:   ", tallies[1]);
        console.log("weighted total votes:  ", total);
        console.log("weighted winner:       ", winner);
        console.log("weighted finalized:    ", finalized);
    }

    /// @notice Voter-root-fix half of the demo, split out for the same
    ///   stack reason as `_approvalDemo`: the election is created from
    ///   a stale root over only the first two voters, the authority
    ///   fixes it to the full three-voter root before the window
    ///   opens, and voter 3 — the one the stale root left out — casts
    ///   the election's only ballot for Red. Fixing after the window
    ///   opened would revert, so the demo fixes first and warps after.
    function _rootFixDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        bytes32[] memory stale = new bytes32[](2);
        stale[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        stale[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        bytes32 staleRoot = Merkle.computeRoot(stale);
        require(staleRoot != voterRoot, "demo: stale root equals the full root");

        string[] memory choices = new string[](2);
        choices[0] = "Red Rover";
        choices[1] = "Blue Rover";
        uint256 rootFixId = voting.createElection(
            "Best Mars Rover - root fix",
            choices,
            staleRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("root-fix election:     ", rootFixId);
        require(rootFixId == ROOT_FIX_ELECTION_ID, "demo: root-fix election id drifted");

        voting.setElectionVoterRoot(ROOT_FIX_ELECTION_ID, voterRoot);
        console.log("root fixed before open");

        vm.warp(block.timestamp + 1 hours + 1);
        bytes32 nullifier3 = Identity.computeNullifier(0xB003, ROOT_FIX_ELECTION_ID);
        voting.castVote(ROOT_FIX_ELECTION_ID, nullifier3, 0, proofA, proofB, proofC);
        console.log("root-fix ballots:      ", nullifiers.spentCount(ROOT_FIX_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(ROOT_FIX_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(ROOT_FIX_ELECTION_ID);
        console.log("root-fix tally Red:    ", tallies[0]);
        console.log("root-fix tally Blue:   ", tallies[1]);
        console.log("root-fix total votes:  ", total);
        console.log("root-fix winner:       ", winner);
        console.log("root-fix finalized:    ", finalized);
    }

    /// @notice Instant-runoff half of the demo, split out for the same
    ///   stack reason as `_approvalDemo`: two more voters join the
    ///   first three (their commitments are derived the same way as in
    ///   step 2 — registration itself is already demonstrated there),
    ///   and a ranked election runs the classic disagreement — Red >
    ///   Blue > Green x2, Blue > Green > Red x2, Green > Red > Blue
    ///   x1. Borda gives Blue 6 points (Red 5, Green 4) so the
    ///   finalized winner is Blue, but instant runoff eliminates
    ///   Green in round 1 and Red wins 3-2 in round 2, so the demo
    ///   prints both and asserts the split.
    function _irvDemo(ZkVoting voting, NullifierRegistry nullifiers) internal {
        bytes32[] memory five = new bytes32[](5);
        five[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        five[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        five[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        five[3] = Identity.computeCommitment(0xD00D, 0xB004);
        five[4] = Identity.computeCommitment(0xE771, 0xB005);
        bytes32 fiveRoot = Merkle.computeRoot(five);

        string[] memory irvChoices = new string[](3);
        irvChoices[0] = "Red Rover";
        irvChoices[1] = "Blue Rover";
        irvChoices[2] = "Green Rover";
        uint256 irvId = voting.createRankedElection(
            "Best Mars Rover - instant runoff",
            irvChoices,
            fiveRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 hours
        );
        console.log("irv election:          ", irvId);
        require(irvId == IRV_ELECTION_ID, "demo: irv election id drifted");
        require(voting.rankedBallotCount(IRV_ELECTION_ID) == 0, "demo: irv ballots non-empty at start");

        uint256[] memory redFirst = new uint256[](3);
        redFirst[0] = 0;
        redFirst[1] = 1;
        redFirst[2] = 2;
        uint256[] memory blueFirst = new uint256[](3);
        blueFirst[0] = 1;
        blueFirst[1] = 2;
        blueFirst[2] = 0;
        uint256[] memory greenFirst = new uint256[](3);
        greenFirst[0] = 2;
        greenFirst[1] = 0;
        greenFirst[2] = 1;
        uint256[5] memory nullifierSecrets =
            [uint256(0xB001), uint256(0xB002), uint256(0xB003), uint256(0xB004), uint256(0xB005)];
        for (uint256 i = 0; i < 5; ++i) {
            uint256[] memory ranking = i < 2 ? redFirst : i < 4 ? blueFirst : greenFirst;
            bytes32 nullifier = Identity.computeNullifier(nullifierSecrets[i], IRV_ELECTION_ID);
            voting.castRankedVote(IRV_ELECTION_ID, nullifier, ranking, proofA, proofB, proofC);
        }
        console.log("irv ballots:           ", nullifiers.spentCount(IRV_ELECTION_ID));
        console.log("irv stored ballots:    ", voting.rankedBallotCount(IRV_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(IRV_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(IRV_ELECTION_ID);
        (uint256 irvWinner, uint256 irvRounds) = voting.irvWinner(IRV_ELECTION_ID);
        console.log("irv borda tally Red:   ", tallies[0]);
        console.log("irv borda tally Blue:  ", tallies[1]);
        console.log("irv borda tally Green: ", tallies[2]);
        console.log("irv total votes:       ", total);
        console.log("irv borda winner:      ", winner);
        console.log("irv winner:            ", irvWinner);
        console.log("irv rounds:            ", irvRounds);
        console.log("irv finalized:         ", finalized);
        require(winner == 1, "demo: Borda winner should be Blue");
        require(irvWinner == 0, "demo: IRV winner should be Red");
        require(irvRounds == 2, "demo: IRV should take 2 rounds");
    }

    /// @notice Results-attestation half of the demo, split out like
    ///   the other steps: the first election (finalized in step 6) is
    ///   attested, and the stored hash is checked against the hash
    ///   recomputed from the chain's own reads — the same check the
    ///   off-chain auditor runs against the export.
    function _attestationDemo(ZkVoting voting) internal {
        require(voting.attestationOf(ELECTION_ID) == bytes32(0), "demo: election 1 already attested");
        voting.attestResults(ELECTION_ID);
        (,, uint256 winner,) = voting.results(ELECTION_ID);
        bytes32 expected = _attestationHash(voting, ELECTION_ID, winner);
        console.log("attested election:     ", ELECTION_ID);
        console.log("attestation hash:");
        console.logBytes32(voting.attestationOf(ELECTION_ID));
        require(voting.attestationOf(ELECTION_ID) == expected, "demo: attestation != recomputed hash");
    }

    /// @notice Ballot-chain half of the demo, split out like the
    ///   other steps: a seventh election runs two ballots (voter 1
    ///   for Red, voter 2 for Blue), and the chain head is checked
    ///   against a recomputation from the pure helpers — genesis,
    ///   then one step per ballot in cast order — the same check the
    ///   off-chain auditor runs against the export. The head is
    ///   printed so it can be compared with what
    ///   `voter_tool.py ballot-chain` computes from the ballot list.
    function _ballotChainDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory chainChoices = new string[](2);
        chainChoices[0] = "Red Rover";
        chainChoices[1] = "Blue Rover";
        uint256 chainId = voting.createElection(
            "Best Mars Rover - ballot chain",
            chainChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 hours
        );
        console.log("ballot chain election: ", chainId);
        require(chainId == BALLOT_CHAIN_ELECTION_ID, "demo: ballot chain election id drifted");
        require(
            voting.ballotChainHeadOf(BALLOT_CHAIN_ELECTION_ID)
                == voting.computeBallotChainGenesis(BALLOT_CHAIN_ELECTION_ID),
            "demo: chain head is not the genesis before any ballot"
        );

        bytes32 chainNullifier1 = Identity.computeNullifier(0xB001, BALLOT_CHAIN_ELECTION_ID);
        voting.castVote(BALLOT_CHAIN_ELECTION_ID, chainNullifier1, 0, proofA, proofB, proofC);
        bytes32 chainNullifier2 = Identity.computeNullifier(0xB002, BALLOT_CHAIN_ELECTION_ID);
        voting.castVote(BALLOT_CHAIN_ELECTION_ID, chainNullifier2, 1, proofA, proofB, proofC);
        console.log("ballot chain ballots:  ", nullifiers.spentCount(BALLOT_CHAIN_ELECTION_ID));

        bytes32 expected = voting.computeBallotChainGenesis(BALLOT_CHAIN_ELECTION_ID);
        expected = voting.computeBallotChainStep(expected, chainNullifier1, 0);
        expected = voting.computeBallotChainStep(expected, chainNullifier2, 1);
        console.log("ballot chain head:");
        console.logBytes32(voting.ballotChainHeadOf(BALLOT_CHAIN_ELECTION_ID));
        require(voting.ballotChainHeadOf(BALLOT_CHAIN_ELECTION_ID) == expected, "demo: chain head != recomputation");

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(BALLOT_CHAIN_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) =
            voting.results(BALLOT_CHAIN_ELECTION_ID);
        console.log("ballot chain tally Red:", tallies[0]);
        console.log("ballot chain tally Blue:", tallies[1]);
        console.log("ballot chain total:    ", total);
        console.log("ballot chain winner:   ", winner);
        console.log("ballot chain finalized:", finalized);
    }

    /// @notice Emergency-pause half of the demo, split out like the
    ///   other steps: an eighth election opens, the authority pauses
    ///   ballot casting, and a ballot attempted while paused is
    ///   rejected — checked with try/catch because the demo runs
    ///   under broadcast, where a reverting call must not be sent
    ///   as a transaction. The rejected ballot spends no nullifier,
    ///   so after `unpause` the same voter casts it and Red wins
    ///   1-0 from that single ballot.
    function _pauseDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory pauseChoices = new string[](2);
        pauseChoices[0] = "Red Rover";
        pauseChoices[1] = "Blue Rover";
        uint256 pauseId = voting.createElection(
            "Best Mars Rover - emergency pause",
            pauseChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 hours
        );
        console.log("pause election:        ", pauseId);
        require(pauseId == PAUSE_ELECTION_ID, "demo: pause election id drifted");

        bytes32 pauseNullifier = Identity.computeNullifier(0xB001, PAUSE_ELECTION_ID);
        voting.pause();
        require(voting.paused(), "demo: contract should be paused");
        try voting.castVote(PAUSE_ELECTION_ID, pauseNullifier, 0, proofA, proofB, proofC) {
            revert("demo: ballot succeeded while paused");
        } catch {}
        require(nullifiers.spentCount(PAUSE_ELECTION_ID) == 0, "demo: paused ballot spent a nullifier");
        console.log("paused ballot rejected: true");

        voting.unpause();
        require(!voting.paused(), "demo: contract should be unpaused");
        voting.castVote(PAUSE_ELECTION_ID, pauseNullifier, 0, proofA, proofB, proofC);
        console.log("pause ballots:         ", nullifiers.spentCount(PAUSE_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(PAUSE_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(PAUSE_ELECTION_ID);
        console.log("pause tally Red:       ", tallies[0]);
        console.log("pause tally Blue:      ", tallies[1]);
        console.log("pause total:           ", total);
        console.log("pause winner:          ", winner);
        console.log("pause finalized:       ", finalized);
        require(winner == 0, "demo: pause winner should be Red");
    }

    /// @notice Election-cloning half of the demo, split out like the
    ///   other steps: the first election (finalized in step 6, quorum
    ///   2) is cloned into a ninth election with a new window. The
    ///   clone copies the source's choices, voter root, pinned
    ///   verifier and quorum — but starts empty, with its own
    ///   ballot-chain genesis — so the two voters who already voted
    ///   in election 1 can vote again (nullifiers are per-election)
    ///   and the re-run finalizes 1-1 with Red winning the tie,
    ///   while election 1's tally stays exactly as it was.
    function _cloneDemo(ZkVoting voting, NullifierRegistry nullifiers) internal {
        (,, bytes32 sourceRoot,,,,,,,) = voting.getElection(ELECTION_ID);
        uint256 cloneId = voting.cloneElection(
            ELECTION_ID, "Best Mars Rover - rerun", block.timestamp, block.timestamp, block.timestamp + 1 hours
        );
        console.log("clone election:        ", cloneId);
        require(cloneId == CLONE_ELECTION_ID, "demo: clone election id drifted");
        require(voting.electionMode(CLONE_ELECTION_ID) == ZkVoting.VotingMode.Single, "demo: clone is not single mode");
        require(voting.quorumOf(CLONE_ELECTION_ID) == 2, "demo: clone quorum was not copied");
        (,, bytes32 cloneRoot,,,,,,,) = voting.getElection(CLONE_ELECTION_ID);
        require(cloneRoot == sourceRoot, "demo: clone voter root was not copied");
        require(
            address(voting.electionVerifier(CLONE_ELECTION_ID)) == address(voting.electionVerifier(ELECTION_ID)),
            "demo: clone verifier was not copied"
        );
        require(
            voting.ballotChainHeadOf(CLONE_ELECTION_ID) == voting.computeBallotChainGenesis(CLONE_ELECTION_ID),
            "demo: clone chain head is not its own genesis"
        );

        // The same two voters vote again — their election-1
        // nullifiers are spent, but the clone has its own scope.
        bytes32 cloneNullifier1 = Identity.computeNullifier(0xB001, CLONE_ELECTION_ID);
        voting.castVote(CLONE_ELECTION_ID, cloneNullifier1, 0, proofA, proofB, proofC);
        bytes32 cloneNullifier2 = Identity.computeNullifier(0xB002, CLONE_ELECTION_ID);
        voting.castVote(CLONE_ELECTION_ID, cloneNullifier2, 1, proofA, proofB, proofC);
        console.log("clone ballots:         ", nullifiers.spentCount(CLONE_ELECTION_ID));

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(CLONE_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(CLONE_ELECTION_ID);
        console.log("clone tally Red:       ", tallies[0]);
        console.log("clone tally Blue:      ", tallies[1]);
        console.log("clone total:           ", total);
        console.log("clone winner:          ", winner);
        console.log("clone finalized:       ", finalized);
        require(winner == 0, "demo: clone winner should be Red on the 1-1 tie");
        // And the source's result is untouched by the re-run.
        (, uint256 sourceTotal,,) = voting.results(ELECTION_ID);
        require(sourceTotal == 2, "demo: source tally changed after cloning");
    }

    /// @notice Election-discovery half of the demo, split out like
    ///   the other steps: the nine elections created above are
    ///   listed back with `getElectionIds` — the full list in
    ///   creation order, a tail page clamped to the three elections
    ///   that exist past offset 6, and an empty page past the end —
    ///   and one row per election is printed, the same listing an
    ///   operator gets from `script/ListElections.s.sol`.
    function _discoveryDemo(ZkVoting voting) internal view {
        uint256 count = voting.electionCount();
        console.log("elections:           ", count);
        require(count == CLONE_ELECTION_ID, "demo: election count drifted");
        uint256[] memory ids = voting.getElectionIds(0, count);
        require(ids.length == count, "demo: full listing is short");
        for (uint256 i = 0; i < ids.length; ++i) {
            require(ids[i] == i + 1, "demo: listed id drifted");
        }
        uint256[] memory tail = voting.getElectionIds(count - 3, 10);
        require(tail.length == 3, "demo: tail page is short");
        require(tail[0] == 7 && tail[1] == 8 && tail[2] == 9, "demo: tail page drifted");
        require(voting.getElectionIds(count, 10).length == 0, "demo: past-end page is not empty");
        for (uint256 i = 0; i < ids.length; ++i) {
            _printElectionRow(voting, ids[i]);
        }
    }

    /// @notice Challenge-window half of the demo, split out like the
    ///   other steps: a tenth election carries a 1-day challenge
    ///   period. Two voters cast (Red and Blue), the window closes,
    ///   and `finalize` is rejected while the cooling-off window is
    ///   open — checked with try/catch because the demo runs under
    ///   broadcast, where a reverting call must not be sent as a
    ///   transaction. Once the window passes the election finalizes
    ///   1-1 with Red winning the tie. The period is frozen once
    ///   voting opens, so changing it mid-election is rejected too.
    function _challengeDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory challengeChoices = new string[](2);
        challengeChoices[0] = "Red Rover";
        challengeChoices[1] = "Blue Rover";
        uint256 challengeId = voting.createElection(
            "Best Mars Rover - challenge window",
            challengeChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("challenge election:    ", challengeId);
        require(challengeId == CHALLENGE_ELECTION_ID, "demo: challenge election id drifted");

        voting.setChallengePeriod(challengeId, 1 days);
        require(voting.challengePeriodOf(challengeId) == 1 days, "demo: challenge period was not set");
        (,,,,, uint256 votingEnd,,,,) = voting.getElection(challengeId);
        require(voting.finalizeAt(challengeId) == votingEnd + 1 days, "demo: finalizeAt is not votingEnd + period");
        console.log("challenge period:      1 day");

        vm.warp(block.timestamp + 1 hours);
        try voting.setChallengePeriod(challengeId, 2 days) {
            revert("demo: challenge period changed after opening");
        } catch {}
        console.log("period frozen at open: true");

        bytes32 challengeNullifier1 = Identity.computeNullifier(0xB001, CHALLENGE_ELECTION_ID);
        voting.castVote(CHALLENGE_ELECTION_ID, challengeNullifier1, 0, proofA, proofB, proofC);
        bytes32 challengeNullifier2 = Identity.computeNullifier(0xB002, CHALLENGE_ELECTION_ID);
        voting.castVote(CHALLENGE_ELECTION_ID, challengeNullifier2, 1, proofA, proofB, proofC);
        console.log("challenge ballots:     ", nullifiers.spentCount(CHALLENGE_ELECTION_ID));

        vm.warp(votingEnd + 1);
        try voting.finalize(CHALLENGE_ELECTION_ID) {
            revert("demo: finalize succeeded inside the challenge window");
        } catch {}
        console.log("finalize in window:    rejected");

        vm.warp(votingEnd + 1 days);
        voting.finalize(CHALLENGE_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) =
            voting.results(CHALLENGE_ELECTION_ID);
        console.log("challenge tally Red:   ", tallies[0]);
        console.log("challenge tally Blue:  ", tallies[1]);
        console.log("challenge total:       ", total);
        console.log("challenge winner:      ", winner);
        console.log("challenge finalized:   ", finalized);
        require(winner == 0, "demo: challenge winner should be Red on the 1-1 tie");
    }

    /// @notice Turnout-stats half of the demo, split out like the
    ///   other steps: an eleventh election declares the 3-voter set
    ///   with `setRegisteredVoterCount`, two voters cast (Red and
    ///   Blue), and the election finalizes 1-1 with Red winning the
    ///   tie. `turnoutOf` reports 2 of 3 voters (6666 bps — the
    ///   basis points round down from 66.67%) and `leaderOf` reports
    ///   Red ahead by a 0 margin, the same stats the off-chain
    ///   `stats` command prints from the export.
    function _turnoutDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory statsChoices = new string[](2);
        statsChoices[0] = "Red Rover";
        statsChoices[1] = "Blue Rover";
        uint256 statsId = voting.createElection(
            "Best Mars Rover - turnout stats",
            statsChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("stats election:       ", statsId);
        require(statsId == STATS_ELECTION_ID, "demo: stats election id drifted");

        voting.setRegisteredVoterCount(statsId, 3);
        require(voting.registeredVoterCountOf(statsId) == 3, "demo: registered-voter count was not set");
        console.log("registered voters:    3");

        vm.warp(block.timestamp + 1 hours);
        bytes32 statsNullifier1 = Identity.computeNullifier(0xB001, STATS_ELECTION_ID);
        voting.castVote(STATS_ELECTION_ID, statsNullifier1, 0, proofA, proofB, proofC);
        bytes32 statsNullifier2 = Identity.computeNullifier(0xB002, STATS_ELECTION_ID);
        voting.castVote(STATS_ELECTION_ID, statsNullifier2, 1, proofA, proofB, proofC);
        console.log("stats ballots:        ", nullifiers.spentCount(STATS_ELECTION_ID));

        _turnoutFinalize(voting);
    }

    /// @notice Turnout-stats finalize half, split out like the other
    ///   steps: the live check and the finalize check in one function
    ///   overflow the EVM stack (the same 16-slot limit behind the
    ///   `getElection` note in ZkVoting).
    function _turnoutFinalize(ZkVoting voting) internal {
        // Live stats mid-election: 2 of 3 voters, Red leading 1-1 on
        // the tie (earliest choice) with a 0 margin.
        (uint256 liveTotal, uint256 liveRegistered, uint256 liveBps) = voting.turnoutOf(STATS_ELECTION_ID);
        require(liveTotal == 2 && liveRegistered == 3 && liveBps == 6666, "demo: live turnout drifted");
        (uint256 liveLeader, uint256 liveLeaderVotes, uint256 liveRunnerUp, uint256 liveMargin) =
            voting.leaderOf(STATS_ELECTION_ID);
        require(
            liveLeader == 0 && liveLeaderVotes == 1 && liveRunnerUp == 1 && liveMargin == 0, "demo: live leader drifted"
        );
        console.log("live turnout (bps):   ", liveBps);
        console.log("live leader margin:   ", liveMargin);

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(STATS_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) = voting.results(STATS_ELECTION_ID);
        console.log("stats tally Red:      ", tallies[0]);
        console.log("stats tally Blue:     ", tallies[1]);
        console.log("stats total:          ", total);
        console.log("stats winner:         ", winner);
        console.log("stats finalized:      ", finalized);
        require(winner == 0, "demo: stats winner should be Red on the 1-1 tie");
        (uint256 finalTotal,, uint256 finalBps) = voting.turnoutOf(STATS_ELECTION_ID);
        require(finalTotal == 2 && finalBps == 6666, "demo: final turnout drifted");
    }

    /// @notice One row of the discovery listing: id, title, mode,
    ///   finalized flag and total votes.
    /// @dev Split out so `_discoveryDemo` never holds a full
    ///   `getElection` tuple and the page loop together on the
    ///   EVM stack.
    function _printElectionRow(ZkVoting voting, uint256 electionId) internal view {
        (string memory title,,,,,, bool finalized, bool cancelled,, uint256 total) = voting.getElection(electionId);
        console.log("election:");
        console.log(electionId);
        console.log(title);
        console.log("mode:");
        console.log(uint8(voting.electionMode(electionId)));
        console.log("finalized:");
        console.log(finalized);
        console.log("cancelled:");
        console.log(cancelled);
        console.log("total votes:");
        console.log(total);
    }

    /// @notice The attestation hash recomputed from on-chain reads.
    /// @dev Split out of `_attestationDemo` for the same stack reason
    ///   as the other demo halves: holding both `results` and
    ///   `getElection` locals in one function overflows the EVM stack.
    function _attestationHash(ZkVoting voting, uint256 electionId, uint256 winner) internal view returns (bytes32) {
        uint8 mode = uint8(voting.electionMode(electionId));
        uint256 quorum = voting.quorumOf(electionId);
        bytes32 root;
        uint256[] memory tallies;
        uint256 total;
        {
            (,, bytes32 r,,,, bool finalized,, uint256[] memory t, uint256 tot) = voting.getElection(electionId);
            require(finalized, "demo: election not finalized");
            root = r;
            tallies = t;
            total = tot;
        }
        return voting.computeAttestationHash(electionId, mode, root, tallies, total, winner, quorum);
    }

    /// @notice Vote delegation: a twelfth election over four voters.
    /// @dev Voters 2 and 4 lend their votes to voter 1; voter 3
    ///   lends theirs and then revokes it to vote Blue directly;
    ///   voter 2's direct ballot is rejected while the loan stands,
    ///   and voter 1 redeems both delegations in one ballot for Red.
    ///   The finalize half (chain check + finalize + prints) lives
    ///   in `_delegationFinalize`, split out like the other steps:
    ///   holding the delegation locals and the results tuple in one
    ///   function overflows the EVM stack.
    function _delegationDemo(ZkVoting voting, NullifierRegistry nullifiers) internal {
        bytes32[] memory four = new bytes32[](4);
        four[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        four[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        four[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        four[3] = Identity.computeCommitment(0xD00D, 0xB004);
        bytes32 fourRoot = Merkle.computeRoot(four);

        string[] memory delegationChoices = new string[](2);
        delegationChoices[0] = "Red Rover";
        delegationChoices[1] = "Blue Rover";
        uint256 delegationId = voting.createElection(
            "Best Mars Rover - delegation",
            delegationChoices,
            fourRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("delegation election:   ", delegationId);
        require(delegationId == DELEGATION_ELECTION_ID, "demo: delegation election id drifted");

        bytes32 delegateCommitment = four[0];
        bytes32 nullifier2 = Identity.computeNullifier(0xB002, DELEGATION_ELECTION_ID);
        bytes32 nullifier3 = Identity.computeNullifier(0xB003, DELEGATION_ELECTION_ID);
        bytes32 nullifier4 = Identity.computeNullifier(0xB004, DELEGATION_ELECTION_ID);

        // Voters 2 and 3 lend their votes to voter 1 before the
        // window opens; voter 3 changes their mind and revokes.
        voting.delegateVote(DELEGATION_ELECTION_ID, nullifier2, delegateCommitment, proofA, proofB, proofC);
        voting.delegateVote(DELEGATION_ELECTION_ID, nullifier3, delegateCommitment, proofA, proofB, proofC);
        require(
            voting.delegationOf(DELEGATION_ELECTION_ID, nullifier2) == delegateCommitment,
            "demo: delegation was not recorded"
        );
        voting.revokeDelegation(DELEGATION_ELECTION_ID, nullifier3, proofA, proofB, proofC);
        require(
            voting.delegationOf(DELEGATION_ELECTION_ID, nullifier3) == bytes32(0),
            "demo: revocation did not clear the delegation"
        );
        console.log("delegations recorded:  2 (1 revoked)");

        vm.warp(block.timestamp + 1 hours);

        // Voter 2's direct ballot is rejected while the loan stands.
        try voting.castVote(DELEGATION_ELECTION_ID, nullifier2, 1, proofA, proofB, proofC) {
            console.log("ERROR: lent-out vote was cast directly");
        } catch {
            console.log("lent-out vote rejected: vote is delegated");
        }

        // Voter 4 lends theirs mid-window, then voter 1 redeems
        // both loans in one ballot for Red.
        voting.delegateVote(DELEGATION_ELECTION_ID, nullifier4, delegateCommitment, proofA, proofB, proofC);
        bytes32[] memory delegators = new bytes32[](2);
        delegators[0] = nullifier2;
        delegators[1] = nullifier4;
        bytes32 nullifier1 = Identity.computeNullifier(0xB001, DELEGATION_ELECTION_ID);
        voting.castDelegatedVote(
            DELEGATION_ELECTION_ID, nullifier1, delegateCommitment, delegators, 0, proofA, proofB, proofC
        );
        require(voting.delegationRedeemed(DELEGATION_ELECTION_ID, nullifier2), "demo: delegation was not redeemed");
        console.log("delegated ballots:     ", nullifiers.spentCount(DELEGATION_ELECTION_ID));

        // Voter 3 votes Blue directly with the vote they took back.
        voting.castVote(DELEGATION_ELECTION_ID, nullifier3, 1, proofA, proofB, proofC);

        _delegationFinalize(voting);
    }

    /// @notice Delegation finalize half: the ballot chain is checked
    ///   against a recomputation from the pure helpers (delegate Red,
    ///   delegator Red, delegator Red, voter 3 Blue — each delegated
    ///   ballot chains on its counted choice), then the election
    ///   finalizes Red 3, Blue 1.
    function _delegationFinalize(ZkVoting voting) internal {
        bytes32 head = voting.computeBallotChainGenesis(DELEGATION_ELECTION_ID);
        head = voting.computeBallotChainStep(head, Identity.computeNullifier(0xB001, DELEGATION_ELECTION_ID), 0);
        head = voting.computeBallotChainStep(head, Identity.computeNullifier(0xB002, DELEGATION_ELECTION_ID), 0);
        head = voting.computeBallotChainStep(head, Identity.computeNullifier(0xB004, DELEGATION_ELECTION_ID), 0);
        head = voting.computeBallotChainStep(head, Identity.computeNullifier(0xB003, DELEGATION_ELECTION_ID), 1);
        require(voting.ballotChainHeadOf(DELEGATION_ELECTION_ID) == head, "demo: delegation chain drifted");
        console.log("delegation chain:      ok");

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(DELEGATION_ELECTION_ID);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) =
            voting.results(DELEGATION_ELECTION_ID);
        console.log("delegation tally Red:  ", tallies[0]);
        console.log("delegation tally Blue: ", tallies[1]);
        console.log("delegation total:      ", total);
        console.log("delegation winner:     ", winner);
        console.log("delegation finalized:  ", finalized);
        require(tallies[0] == 3 && tallies[1] == 1 && total == 4, "demo: delegation tally drifted");
        require(winner == 0, "demo: delegation winner should be Red");
    }

    /// @notice Multi-winner top-k: a thirteenth election elects a
    ///   3-seat council from five candidates by approval ballot.
    /// @dev Voter 1 approves Ares + Deimos, voter 2 approves Phobos
    ///   + Deimos + Olympus, voter 3 approves Ares + Phobos +
    ///   Deimos — tallies Deimos 3, Ares 2, Phobos 2, Olympus 1,
    ///   Elysium 0 — so the three seats go to Deimos, Ares and
    ///   Phobos, in that order. The ranking is read live before
    ///   finalization and checked again after it.
    function _topWinnersDemo(ZkVoting voting, NullifierRegistry nullifiers, bytes32 voterRoot) internal {
        string[] memory councilChoices = new string[](5);
        councilChoices[0] = "Ares";
        councilChoices[1] = "Phobos";
        councilChoices[2] = "Deimos";
        councilChoices[3] = "Olympus";
        councilChoices[4] = "Elysium";
        uint256 councilId = voting.createApprovalElection(
            "Mars Council - top 3",
            councilChoices,
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp + 1 hours,
            block.timestamp + 2 hours
        );
        console.log("council election:     ", councilId);
        require(councilId == TOP_WINNERS_ELECTION_ID, "demo: council election id drifted");

        vm.warp(block.timestamp + 1 hours);
        bytes32 councilNullifier1 = Identity.computeNullifier(0xB001, TOP_WINNERS_ELECTION_ID);
        voting.castApprovalVote(TOP_WINNERS_ELECTION_ID, councilNullifier1, 5, proofA, proofB, proofC);
        bytes32 councilNullifier2 = Identity.computeNullifier(0xB002, TOP_WINNERS_ELECTION_ID);
        voting.castApprovalVote(TOP_WINNERS_ELECTION_ID, councilNullifier2, 14, proofA, proofB, proofC);
        bytes32 councilNullifier3 = Identity.computeNullifier(0xB003, TOP_WINNERS_ELECTION_ID);
        voting.castApprovalVote(TOP_WINNERS_ELECTION_ID, councilNullifier3, 7, proofA, proofB, proofC);
        console.log("council ballots:      ", nullifiers.spentCount(TOP_WINNERS_ELECTION_ID));

        // Live read, before finalization: Deimos 3, Ares 2, Phobos 2.
        (uint256[] memory liveWinners, uint256[] memory liveVotes) = voting.topWinners(TOP_WINNERS_ELECTION_ID, 3);
        require(liveWinners[0] == 2 && liveWinners[1] == 0 && liveWinners[2] == 1, "demo: live top-3 drifted");
        require(liveVotes[0] == 3 && liveVotes[1] == 2 && liveVotes[2] == 2, "demo: live top-3 votes drifted");
        console.log("live top-3:           Deimos, Ares, Phobos");

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(TOP_WINNERS_ELECTION_ID);
        (uint256[] memory winners, uint256[] memory votes) = voting.topWinners(TOP_WINNERS_ELECTION_ID, 3);
        (uint256[] memory tallies, uint256 total, uint256 winner, bool finalized) =
            voting.results(TOP_WINNERS_ELECTION_ID);
        console.log("council tallies:      ", tallies[0], tallies[1], tallies[2]);
        console.log("council tallies cont: ", tallies[3], tallies[4]);
        console.log("council total:        ", total);
        console.log("council winner:       ", winner);
        console.log("council finalized:    ", finalized);
        require(
            winners[0] == 2 && winners[1] == 0 && winners[2] == 1 && votes[0] == 3 && votes[1] == 2 && votes[2] == 2,
            "demo: finalized top-3 drifted"
        );
        require(winner == 2, "demo: council winner should be Deimos");
    }
}
