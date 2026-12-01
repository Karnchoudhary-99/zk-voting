// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Ownable} from "./Ownable.sol";
import {IVerifier} from "./IVerifier.sol";
import {NullifierRegistry} from "./NullifierRegistry.sol";

/// @title ZkVoting — election lifecycle for private on-chain voting
/// @notice The election authority (owner) creates elections and registers
///   voters; anyone may cast a ballot during the voting window by
///   presenting a zero-knowledge proof, and anyone may read the tally
///   once the election is finalized.
///
///   A ballot is (nullifier, choice, proof). The proof is verified
///   against the public inputs [voterRoot, nullifier, electionId, choice]
///   (see `IVerifier`): it shows the voter knows the secrets for a
///   commitment inside the election's voter root, that the nullifier is
///   derived from those secrets and this election, and that the vote is
///   for the stated choice — without revealing which commitment voted.
///   The nullifier is then spent in the `NullifierRegistry`, so a second
///   ballot from the same identity reuses the nullifier and reverts.
///
///   The voter root is a Merkle root over the registered identity
///   commitments (see `Merkle.computeRoot`), snapshotted when the
///   election is created. Registrations after that snapshot do not
///   change the election's root: an election's voter set is fixed at
///   creation, which is what makes the tally auditable. If the root
///   was wrong — a voter set built from stale registrations, say —
///   the owner can fix it with `setElectionVoterRoot`, but only
///   before the voting window opens: no ballot can exist yet at that
///   point (ballots are only accepted inside the window), so the fix
///   strands nobody's proof. Once voting opens the root is frozen,
///   exactly like the pinned verifier and the quorum.
///
///   Each election pins its own verifier at creation (pass
///   `address(0)` to use the contract-wide default). Pinning matters
///   because circuits get upgraded: voters build proofs against one
///   circuit version, and a mid-election verifier swap would strand
///   their proofs. The owner may still fix a misconfigured verifier
///   with `setElectionVerifier`, but only before the voting window
///   opens — once ballots can be cast, the verifier is frozen.
///
///   An election may also carry a quorum: a minimum number of ballots
///   for the result to count, set with `setQuorum` before the window
///   opens (0 = no requirement). `finalize` reverts while turnout is
///   short, so the authority extends the window to collect more
///   ballots — or cancels the election if the bar cannot be met. The
///   quorum is frozen once voting opens, so voters are never judged
///   against a bar that moved mid-election.
///
///   An election may also carry a challenge period: a cooling-off
///   delay between the voting window closing and `finalize`, set with
///   `setChallengePeriod` before the window opens (0 = no delay, the
///   default). While the window is open, `finalize` reverts — the
///   delay is time for auditors and voters to check the ballots and
///   the tally against the chain, and for the authority to cancel a
///   compromised election before its result becomes immutable. Like
///   the quorum it is frozen once voting opens, so the finalize time
///   voters were promised cannot move after they have voted. The
///   period is capped at 365 days: a longer delay would be a
///   finalization lock-up by another name, and the cap keeps the
///   `votingEnd + challengePeriod` arithmetic overflow-free.
///
///   Turnout is a headline stat, not a gate: the authority declares
///   how many voters the root covers with `setRegisteredVoterCount`
///   before the window opens, and `turnoutOf` reports ballots cast
///   against that count in basis points. The count is the authority's
///   word — the contract cannot count the root's leaves, a Merkle
///   root is opaque — so an understated count reports over 100%
///   rather than being silently capped: the overrun is the signal
///   that the declared count disagrees with the ballots. `leaderOf`
///   is the live leader with its margin over the runner-up (the
///   pre-finalization leader `results` also reports, plus the gap),
///   so dashboards can show a race without waiting for finalization.
///   Both views are read-only and work before, during and after
///   voting; neither changes the tally.
///
///   The authority can also halt ballot casting across every election
///   at once with `pause` — the emergency brake for a verifier bug,
///   a bad circuit deployment, or a compromised operator key discovered
///   mid-election. While paused, all four cast functions revert
///   (`VotingIsPaused`) and no ballot is accepted anywhere; nothing
///   already cast is touched, and the authority can still finalize,
///   cancel, extend or attest while paused. `unpause` resumes voting
///   exactly where it left off — a paused window keeps running down
///   in real time, so the authority extends the window if the pause
///   ate the time voters needed. The pause is global on purpose: a
///   broken verifier affects every election pinned to it, and a
///   per-election switch would let a bad election keep running while
///   the operator triages the others.
///
///   A finished election can be re-run with `cloneElection`: it
///   copies the source's choices, voter root, pinned verifier, mode,
///   quorum and challenge period into a fresh election with a new
///   title and window.
///   The clone starts empty — no ballots, zero tallies, its own
///   ballot-chain genesis — so the re-run never inherits the
///   source's votes, and a voter who voted in the source can still
///   vote in the clone (nullifiers are per-election).
///
///   Voting mode: most elections are single-choice (one ballot = one
///   choice). An approval election (`createApprovalElection`) lets each
///   voter approve any subset of the choices: the ballot carries a
///   bitmask (`approvals`, bit `i` set = choice `i` approved, at least
///   one bit set, no bits above the choice count) and the tally counts
///   one approval per set bit, so `totalVotes` still counts ballots
///   while the tallies can sum to more than `totalVotes`. The winner
///   is the choice with the most approvals (ties go to the
///   earliest-listed choice). The bitmask is the fourth public input
///   of the proof, exactly where a single choice would be, so the
///   proof binds the ballot to the approved set. The mode is fixed at
///   creation and never changes — `castVote` only works on
///   single-choice elections and `castApprovalVote` only on approval
///   ones, so a ballot can never be counted under the wrong rules.
///
///   A ranked election (`createRankedElection`) lets each voter rank
///   every choice from most to least preferred, and counts Borda
///   points: the top-ranked choice gets `n - 1` points, the next
///   `n - 2`, down to 0 for the last. The tally for a choice is its
///   total Borda score and the winner is the highest score (ties go
///   to the earliest-listed choice). The ranking is packed into the
///   proof's fourth public input — 4 bits per rank position, so up
///   to 16 choices fit in 64 bits — which binds the ballot to the
///   exact ranking. A ballot must rank every choice exactly once:
///   a partial ranking, a duplicate, or an out-of-range index
///   reverts (`InvalidRanking`).
///
///   A weighted election (`createWeightedElection`) gives each voter a
///   weight — a token balance, a stake, a share count — and counts
///   each ballot at its weight: the tally for a choice is the sum of
///   the weights of the ballots cast for it, and the winner is the
///   highest weighted tally (ties go to the earliest-listed choice).
///   The voter root is over weighted leaves
///   (`Identity.computeWeightedLeaf`: keccak256(commitment, weight)),
///   and the ballot binds its choice and weight together in the
///   proof's fourth public input as keccak256(choice, weight) reduced
///   modulo the alt_bn128 scalar field — the reduction keeps the input
///   a valid field element, which `Groth16Verifier` requires, while
///   the proof still binds the ballot to exactly one (choice, weight)
///   pair. A zero weight reverts (`ZeroWeight`): a weightless ballot
///   would spend a nullifier while counting for nothing. `totalVotes`
///   still counts ballots, not weight, and the quorum counts ballots
///   too — a single heavy voter can win the tally but cannot meet a
///   quorum on their own.
///
///   Multi-winner: every mode above elects one winner, but a council
///   or a shortlist needs the top k. `topWinners` ranks the top k
///   choices by tally in any mode — approvals in approval elections,
///   Borda scores in ranked ones, weight in weighted ones — with
///   ties going to the earliest-listed choice, like the winner.
///   It is a view, so it reads live tallies before finalization too.
///
///   Time model: `registrationDeadline` is when registration for the
///   election closes, `votingStart`/`votingEnd` bound the ballot window,
///   and `finalize` may only run after `votingEnd`. The authority calls
///   `finalize` once; after that the results are immutable.
///
///   After finalization the authority may anchor the result on-chain
///   with `attestResults`: it stores `keccak256(abi.encode(electionId,
///   mode, voterRoot, tallies, totalVotes, winningChoice, quorum))`,
///   the exact hash the off-chain tool recomputes from the exported
///   result (`tools/voter_tool.py: compute_attestation_hash`). The
///   attestation is evidence, not proof — a compromised operator key
///   could attest a wrong result — but it binds the published result
///   to the chain: anyone holding the export can check the hash
///   matches the anchor, and a tampered export fails the check. The
///   attestation is one-shot (a second call reverts) because the
///   finalized state it hashes can never change, so there is nothing
///   legitimate to re-attest.
///
///   Every ballot also extends a tamper-evident ballot chain: each
///   election holds a running hash head, seeded at creation from the
///   election id alone (`computeBallotChainGenesis`) and stepped on
///   every cast ballot with `keccak256(prevHead, nullifier, voteData)`,
///   where `voteData` is the ballot's fourth public input (the choice,
///   the approval bitmask, the packed ranking, or the bound
///   choice-weight value) — except a delegated ballot, which chains
///   on its counted choice (see `castDelegatedVote`), so the auditor
///   recomputing from `BallotCast` events still matches. The head therefore commits to the exact
///   ballots cast, in the exact order they were cast: a dropped,
///   inserted, reordered or altered ballot recomputes to a different
///   head. The chain is independent of the voter root on purpose — a
///   pre-open root fix (`setElectionVoterRoot`) changes no ballot and
///   must not invalidate the chain. Anyone holding the ballot list
///   (from `BallotCast` events) can recompute the head off-chain
///   (`tools/voter_tool.py: compute_ballot_chain`) and check it
///   against `ballotChainHeadOf` — the export carries the head so the
///   auditor's eleventh check does exactly that. The chain does not
///   hide anything: nullifiers and vote contents are already public
///   in the ballot events, so it adds tamper evidence, not privacy.
contract ZkVoting is Ownable {
    /// @notice Minimum number of choices in an election.
    uint256 public constant MIN_CHOICES = 2;

    /// @notice Maximum number of choices in an election.
    uint256 public constant MAX_CHOICES = 16;

    /// @notice Longest challenge period an election may carry.
    /// @dev 365 days — long enough for any real audit, short enough
    ///   that `votingEnd + challengePeriod` can never overflow and a
    ///   challenge period can never become a finalization lock-up.
    uint256 public constant MAX_CHALLENGE_PERIOD = 365 days;

    /// @notice Most delegated ballots one `castDelegatedVote` may redeem.
    /// @dev Caps the redemption loop so a single call cannot run away
    ///   on gas: a delegate carrying more delegations redeems them
    ///   across several calls, one batch at a time.
    uint256 public constant MAX_DELEGATED_PER_BALLOT = 32;

    /// @notice Order of the alt_bn128 scalar field.
    /// @dev Public inputs must be below this (see `Groth16Verifier`,
    ///   which holds the same constant): the weighted ballot's fourth
    ///   input is a hash reduced modulo this value for exactly that
    ///   reason. Duplicated here because the verifier keeps it internal.
    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @notice How ballots are counted in an election.
    /// @dev Single: one ballot votes for exactly one choice.
    ///   Approval: one ballot approves any subset of the choices,
    ///   carried as a bitmask (bit i = choice i approved).
    ///   Ranked: one ballot ranks every choice (a permutation), and
    ///   each choice scores Borda points (n - 1 for first, 0 for last).
    ///   The ballot's packed ranking is also stored, so the
    ///   instant-runoff winner can be recomputed on demand
    ///   (`irvWinner`) — a second opinion that can disagree with the
    ///   Borda winner, which stays the finalized result.
    ///   Weighted: one ballot votes for exactly one choice, counted at
    ///   the voter's weight; tallies are weighted sums.
    enum VotingMode {
        Single,
        Approval,
        Ranked,
        Weighted
    }

    struct Election {
        string title;
        string[] choices;
        bytes32 voterRoot;
        IVerifier verifier;
        VotingMode mode;
        uint256 registrationDeadline;
        uint256 votingStart;
        uint256 votingEnd;
        uint256 quorum;
        uint256 challengePeriod;
        /// @notice How many voters the authority declares the voter
        ///   root covers — the denominator of the turnout stat
        ///   (`turnoutOf`). It is metadata, not a gate: the root is
        ///   what admits a ballot, and the count never blocks voting
        ///   or finalization. Set with `setRegisteredVoterCount`
        ///   before the window opens (0 = undeclared, the default);
        ///   frozen once voting opens, like the quorum.
        uint256 registeredVoterCount;
        bool finalized;
        bool cancelled;
        uint256[] tallies;
        uint256 totalVotes;
        bytes32 ballotChainHead;
    }

    IVerifier public verifier;
    NullifierRegistry public nullifierRegistry;

    /// @notice Whether ballot casting is halted across all elections
    ///   (`pause`). Reads false in normal operation; while true, all
    ///   four cast functions revert and no ballot is accepted anywhere.
    bool public paused;

    mapping(uint256 => Election) private _elections;
    uint256 private _nextElectionId = 1;

    /// @notice Packed rankings cast in each ranked election, in cast
    ///   order (one uint256 per ballot, 4 bits per rank position, top
    ///   rank in the lowest nibble — the same packing `castRankedVote`
    ///   binds into the proof). Only ranked elections have entries;
    ///   the ballots are the record `irvWinner` recomputes from, so
    ///   an auditor can replay the instant-runoff count without
    ///   trusting the operator's off-chain copy.
    mapping(uint256 => uint256[]) private _rankedBallots;

    /// @notice On-chain results attestation per election
    ///   (`attestResults`): the hash of the finalized result, or
    ///   `bytes32(0)` when the election has not been attested. The
    ///   attestation is written once, after finalization, and the
    ///   finalized state it hashes is immutable — so a stored hash
    ///   can never go stale.
    mapping(uint256 => bytes32) private _attestations;

    /// @notice Vote delegations per election (`delegateVote`): the
    ///   delegate's identity commitment a nullifier's vote is lent
    ///   to, or `bytes32(0)` when the nullifier has no outstanding
    ///   delegation. A delegation is recorded by the delegator's
    ///   proof, consumes no nullifier until the delegate redeems it,
    ///   and is deleted by `revokeDelegation` — so a delegator who
    ///   changes their mind votes directly again. The record survives
    ///   redemption (see `_delegationRedeemed`) so `castVote` can
    ///   tell a lent-out vote from a spent one.
    mapping(uint256 => mapping(bytes32 => bytes32)) private _delegations;

    /// @notice Whether a delegation has been redeemed (`castDelegatedVote`).
    /// @dev Only meaningful while `_delegations` holds the record: a
    ///   redeemed delegation's nullifier is spent in the registry, so
    ///   the delegator can neither vote directly nor revoke — the
    ///   vote is cast, and the record stays only as the audit trail.
    mapping(uint256 => mapping(bytes32 => bool)) private _delegationRedeemed;

    event ElectionCreated(
        uint256 indexed electionId,
        string title,
        bytes32 voterRoot,
        VotingMode mode,
        uint256 votingStart,
        uint256 votingEnd
    );
    event ElectionCloned(uint256 indexed sourceElectionId, uint256 indexed electionId);
    event BallotCast(uint256 indexed electionId, bytes32 indexed nullifier, uint256 choice);
    event BallotChained(uint256 indexed electionId, uint256 indexed ballotIndex, bytes32 indexed newHead);
    event WeightedBallotCast(uint256 indexed electionId, bytes32 indexed nullifier, uint256 choice, uint256 weight);
    event ElectionFinalized(uint256 indexed electionId, uint256 winningChoice, uint256 winningVotes);
    event ElectionCancelled(uint256 indexed electionId);
    event ResultsAttested(uint256 indexed electionId, bytes32 indexed resultsHash);
    event VotingPaused();
    event VotingResumed();
    event VotingWindowExtended(uint256 indexed electionId, uint256 newVotingEnd);
    event VerifierUpdated(address indexed verifier);
    event ElectionVerifierUpdated(uint256 indexed electionId, address indexed verifier);
    event ElectionVoterRootUpdated(uint256 indexed electionId, bytes32 indexed newVoterRoot);
    event QuorumUpdated(uint256 indexed electionId, uint256 quorum);
    event ChallengePeriodUpdated(uint256 indexed electionId, uint256 challengePeriod);
    event RegisteredVoterCountUpdated(uint256 indexed electionId, uint256 registeredVoterCount);
    event VoteDelegated(uint256 indexed electionId, bytes32 indexed nullifier, bytes32 indexed delegateCommitment);
    event DelegationRevoked(uint256 indexed electionId, bytes32 indexed nullifier);
    event DelegatedVotesCast(uint256 indexed electionId, bytes32 indexed nullifier, uint256 delegatedCount);

    error InvalidChoiceCount(uint256 count);
    error ZeroVoterRoot();
    error InvalidWindow();
    error ElectionNotFound(uint256 electionId);
    error VotingNotOpen(uint256 electionId);
    error VotingClosed(uint256 electionId);
    error InvalidChoice(uint256 choice);
    error ZeroNullifier();
    error InvalidProof(uint256 electionId);
    error AlreadyFinalized(uint256 electionId);
    error AlreadyCancelled(uint256 electionId);
    error ElectionIsCancelled(uint256 electionId);
    error InvalidExtension(uint256 electionId);
    error VotingNotEnded(uint256 electionId);
    error ChallengeWindowOpen(uint256 electionId, uint256 finalizeAt);
    error ChallengePeriodTooLong(uint256 challengePeriod);
    error VotingAlreadyOpen(uint256 electionId);
    error QuorumNotMet(uint256 electionId, uint256 totalVotes, uint256 quorum);
    error WrongVotingMode(uint256 electionId);
    error InvalidApprovals(uint256 approvals);
    error InvalidTopK(uint256 k);
    error InvalidRanking();
    error ZeroWeight(uint256 electionId);
    error NoBallots(uint256 electionId);
    error BallotIndexOutOfRange(uint256 electionId, uint256 index);
    error NotFinalized(uint256 electionId);
    error ResultsAlreadyAttested(uint256 electionId);
    error VotingIsPaused();
    error AlreadyPaused();
    error NotPaused();
    error InvalidDelegate();
    error AlreadyDelegated(uint256 electionId, bytes32 nullifier);
    error NoDelegation(uint256 electionId, bytes32 nullifier);
    error DelegationRedeemed(uint256 electionId, bytes32 nullifier);
    error WrongDelegate(uint256 electionId, bytes32 nullifier);
    error VoteIsDelegated(uint256 electionId);
    error TooManyDelegatedBallots(uint256 count);
    error BallotAlreadyCast(uint256 electionId, bytes32 nullifier);
    error SelfDelegation(uint256 electionId);

    constructor(IVerifier verifier_, NullifierRegistry nullifierRegistry_) {
        if (address(verifier_) == address(0) || address(nullifierRegistry_) == address(0)) revert ZeroAddress();
        verifier = verifier_;
        nullifierRegistry = nullifierRegistry_;
    }

    /// @notice Create a single-choice election with a snapshotted voter root.
    /// @dev The voter root must already cover every voter allowed in
    ///   this election; registrations after creation do not affect it.
    ///   Pass `address(0)` as `verifier_` to pin the current default
    ///   verifier; pass an explicit verifier to pin a different
    ///   circuit version for this election only.
    function createElection(
        string calldata title,
        string[] calldata choices,
        bytes32 voterRoot,
        IVerifier verifier_,
        uint256 registrationDeadline,
        uint256 votingStart,
        uint256 votingEnd
    ) external onlyOwner returns (uint256 electionId) {
        return _createElection(
            title, choices, voterRoot, verifier_, registrationDeadline, votingStart, votingEnd, VotingMode.Single
        );
    }

    /// @notice Create an approval election with a snapshotted voter root.
    /// @dev Same rules as `createElection`, except each ballot approves
    ///   a subset of the choices (see `castApprovalVote`). The mode is
    ///   fixed at creation and never changes.
    function createApprovalElection(
        string calldata title,
        string[] calldata choices,
        bytes32 voterRoot,
        IVerifier verifier_,
        uint256 registrationDeadline,
        uint256 votingStart,
        uint256 votingEnd
    ) external onlyOwner returns (uint256 electionId) {
        return _createElection(
            title, choices, voterRoot, verifier_, registrationDeadline, votingStart, votingEnd, VotingMode.Approval
        );
    }

    /// @notice Create a ranked-choice (Borda) election with a snapshotted voter root.
    /// @dev Same rules as `createElection`, except each ballot ranks
    ///   every choice (see `castRankedVote`) and the tallies are Borda
    ///   scores. The mode is fixed at creation and never changes.
    ///   Every ranked ballot's packed ranking is stored on-chain, so
    ///   `irvWinner` can recompute the instant-runoff winner from the
    ///   ballots themselves at any time.
    function createRankedElection(
        string calldata title,
        string[] calldata choices,
        bytes32 voterRoot,
        IVerifier verifier_,
        uint256 registrationDeadline,
        uint256 votingStart,
        uint256 votingEnd
    ) external onlyOwner returns (uint256 electionId) {
        return _createElection(
            title, choices, voterRoot, verifier_, registrationDeadline, votingStart, votingEnd, VotingMode.Ranked
        );
    }

    /// @notice Create a weighted election with a snapshotted voter root.
    /// @dev Same rules as `createElection`, except each ballot counts at
    ///   the voter's weight (see `castWeightedVote`) and the tallies are
    ///   weighted sums. The voter root MUST be over weighted leaves
    ///   (`Identity.computeWeightedLeaf` of each commitment and its
    ///   weight) — a root over bare commitments has no weight for the
    ///   proof to bind, and every weighted ballot would fail
    ///   verification in a real circuit. The mode is fixed at creation
    ///   and never changes.
    function createWeightedElection(
        string calldata title,
        string[] calldata choices,
        bytes32 voterRoot,
        IVerifier verifier_,
        uint256 registrationDeadline,
        uint256 votingStart,
        uint256 votingEnd
    ) external onlyOwner returns (uint256 electionId) {
        return _createElection(
            title, choices, voterRoot, verifier_, registrationDeadline, votingStart, votingEnd, VotingMode.Weighted
        );
    }

    /// @notice Clone an election's configuration into a fresh election.
    /// @dev Copies the source's choices, voter root, pinned verifier,
    ///   voting mode and quorum; the clone starts empty — zero tallies,
    ///   no ballots, its own ballot-chain genesis — so a re-run never
    ///   inherits the source's votes. The source may be finalized or
    ///   cancelled; only its configuration is copied, never its state,
    ///   so cloning a finished election to run it again next week is
    ///   the intended use. The caller supplies a new title and a new
    ///   window; the clone's quorum is copied silently (no separate
    ///   `setQuorum` call needed) and the `QuorumUpdated` event is
    ///   emitted when the copied quorum is non-zero. Owner-only, like
    ///   creation. The source's ballots stay scoped to the source: a
    ///   voter who voted in the source can still vote in the clone,
    ///   because nullifiers are per-election.
    function cloneElection(
        uint256 sourceId,
        string calldata title,
        uint256 registrationDeadline,
        uint256 votingStart,
        uint256 votingEnd
    ) external onlyOwner returns (uint256 electionId) {
        Election storage source = _elections[sourceId];
        if (source.votingEnd == 0) revert ElectionNotFound(sourceId);
        string[] memory choices = source.choices;
        electionId = _createElection(
            title, choices, source.voterRoot, source.verifier, registrationDeadline, votingStart, votingEnd, source.mode
        );
        if (source.quorum != 0) {
            _elections[electionId].quorum = source.quorum;
            emit QuorumUpdated(electionId, source.quorum);
        }
        if (source.challengePeriod != 0) {
            _elections[electionId].challengePeriod = source.challengePeriod;
            emit ChallengePeriodUpdated(electionId, source.challengePeriod);
        }
        if (source.registeredVoterCount != 0) {
            _elections[electionId].registeredVoterCount = source.registeredVoterCount;
            emit RegisteredVoterCountUpdated(electionId, source.registeredVoterCount);
        }
        emit ElectionCloned(sourceId, electionId);
    }

    /// @notice Shared election creation for all voting modes.
    function _createElection(
        string memory title,
        string[] memory choices,
        bytes32 voterRoot,
        IVerifier verifier_,
        uint256 registrationDeadline,
        uint256 votingStart,
        uint256 votingEnd,
        VotingMode mode
    ) internal returns (uint256 electionId) {
        if (choices.length < MIN_CHOICES || choices.length > MAX_CHOICES) {
            revert InvalidChoiceCount(choices.length);
        }
        if (voterRoot == bytes32(0)) revert ZeroVoterRoot();
        if (registrationDeadline > votingStart || votingStart >= votingEnd || votingEnd <= block.timestamp) {
            revert InvalidWindow();
        }
        electionId = _nextElectionId;
        unchecked {
            ++_nextElectionId;
        }
        Election storage election = _elections[electionId];
        election.title = title;
        for (uint256 i = 0; i < choices.length; ++i) {
            election.choices.push(choices[i]);
        }
        election.voterRoot = voterRoot;
        election.verifier = address(verifier_) == address(0) ? verifier : verifier_;
        election.mode = mode;
        election.registrationDeadline = registrationDeadline;
        election.votingStart = votingStart;
        election.votingEnd = votingEnd;
        election.tallies = new uint256[](choices.length);
        election.ballotChainHead = computeBallotChainGenesis(electionId);
        emit ElectionCreated(electionId, title, voterRoot, mode, votingStart, votingEnd);
    }

    /// @notice Cast a ballot during the voting window.
    /// @dev Verifies the ZK proof first, then spends the nullifier —
    ///   a double vote reverts in the registry. The choice is part of
    ///   the public inputs, so the proof binds the ballot to the choice.
    function castVote(
        uint256 electionId,
        bytes32 nullifier,
        uint256 choice,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (paused) revert VotingIsPaused();
        if (election.mode != VotingMode.Single) revert WrongVotingMode(electionId);
        if (block.timestamp < election.votingStart) revert VotingNotOpen(electionId);
        if (block.timestamp > election.votingEnd) revert VotingClosed(electionId);
        if (choice >= election.choices.length) revert InvalidChoice(choice);
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        // A lent-out vote cannot be cast directly: the delegator's
        // ballot belongs to the delegate until the delegation is
        // revoked (or redeemed, after which the nullifier is spent
        // and the registry rejects the replay itself).
        if (_delegations[electionId][nullifier] != bytes32(0) && !_delegationRedeemed[electionId][nullifier]) {
            revert VoteIsDelegated(electionId);
        }

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = choice;
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        nullifierRegistry.spendNullifier(electionId, nullifier);
        _chainBallot(election, electionId, nullifier, choice);
        unchecked {
            ++election.tallies[choice];
            ++election.totalVotes;
        }
        emit BallotCast(electionId, nullifier, choice);
    }

    /// @notice Cast an approval ballot during the voting window.
    /// @dev Only for approval elections (`createApprovalElection`).
    ///   `approvals` is a bitmask: bit `i` set approves choice `i`.
    ///   At least one bit must be set and no bit may sit above the
    ///   choice count. The bitmask is the fourth public input of the
    ///   proof, exactly where a single choice would be, so the proof
    ///   binds the ballot to the approved set. Each set bit adds one
    ///   approval to that choice's tally; `totalVotes` counts the
    ///   ballot once, so tallies can sum to more than `totalVotes`.
    ///   Quorum counts ballots, not approvals.
    function castApprovalVote(
        uint256 electionId,
        bytes32 nullifier,
        uint256 approvals,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (paused) revert VotingIsPaused();
        if (election.mode != VotingMode.Approval) revert WrongVotingMode(electionId);
        if (block.timestamp < election.votingStart) revert VotingNotOpen(electionId);
        if (block.timestamp > election.votingEnd) revert VotingClosed(electionId);
        if (approvals == 0 || approvals >> election.choices.length != 0) revert InvalidApprovals(approvals);
        if (nullifier == bytes32(0)) revert ZeroNullifier();

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = approvals;
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        nullifierRegistry.spendNullifier(electionId, nullifier);
        _chainBallot(election, electionId, nullifier, approvals);
        uint256 remaining = approvals;
        for (uint256 i = 0; i < election.choices.length; ++i) {
            if (remaining & 1 == 1) {
                unchecked {
                    ++election.tallies[i];
                }
            }
            remaining >>= 1;
        }
        unchecked {
            ++election.totalVotes;
        }
        emit BallotCast(electionId, nullifier, approvals);
    }

    /// @notice Cast a ranked ballot during the voting window.
    /// @dev Only for ranked elections (`createRankedElection`).
    ///   `ranking` lists every choice exactly once, most preferred
    ///   first: `ranking[0]` is the voter's top choice. Each choice
    ///   scores Borda points — `n - 1` for the top rank, down to 0
    ///   for the last — so the tallies are Borda scores and can sum
    ///   to `totalVotes * n * (n - 1) / 2`; `totalVotes` still counts
    ///   ballots, and the quorum counts ballots too. The ranking is
    ///   packed into the proof's fourth public input (4 bits per rank
    ///   position, top rank in the lowest nibble), so the proof binds
    ///   the ballot to the exact ranking. A ranking that is short,
    ///   repeats a choice, or names an out-of-range choice reverts
    ///   (`InvalidRanking`). The packed ranking is also stored
    ///   on-chain (see `rankedBallotAt`) so the instant-runoff winner
    ///   can be recomputed from the ballots later (`irvWinner`).
    function castRankedVote(
        uint256 electionId,
        bytes32 nullifier,
        uint256[] calldata ranking,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (paused) revert VotingIsPaused();
        if (election.mode != VotingMode.Ranked) revert WrongVotingMode(electionId);
        if (block.timestamp < election.votingStart) revert VotingNotOpen(electionId);
        if (block.timestamp > election.votingEnd) revert VotingClosed(electionId);
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        uint256 packed = _packRanking(ranking, election.choices.length);

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = packed;
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        nullifierRegistry.spendNullifier(electionId, nullifier);
        _chainBallot(election, electionId, nullifier, packed);
        _rankedBallots[electionId].push(packed);
        uint256 n = election.choices.length;
        for (uint256 i = 0; i < n; ++i) {
            unchecked {
                election.tallies[ranking[i]] += n - 1 - i;
            }
        }
        unchecked {
            ++election.totalVotes;
        }
        emit BallotCast(electionId, nullifier, packed);
    }

    /// @notice Cast a weighted ballot during the voting window.
    /// @dev Only for weighted elections (`createWeightedElection`).
    ///   The ballot counts at `weight`: the choice's tally grows by
    ///   the weight, while `totalVotes` still counts the ballot once
    ///   (and the quorum counts ballots, not weight). The choice and
    ///   weight are bound together in the proof's fourth public input
    ///   (`_bindChoiceWeight`), so the proof covers exactly the
    ///   (choice, weight) pair being cast — a voter cannot reuse a
    ///   proof made for one weight to cast another. A zero weight
    ///   reverts: it would spend a nullifier while counting for
    ///   nothing. Both events fire: `BallotCast` (the choice, for
    ///   uniform indexing) and `WeightedBallotCast` (choice + weight,
    ///   the record an auditor recomputes the weighted tally from).
    function castWeightedVote(
        uint256 electionId,
        bytes32 nullifier,
        uint256 choice,
        uint256 weight,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (paused) revert VotingIsPaused();
        if (election.mode != VotingMode.Weighted) revert WrongVotingMode(electionId);
        if (block.timestamp < election.votingStart) revert VotingNotOpen(electionId);
        if (block.timestamp > election.votingEnd) revert VotingClosed(electionId);
        if (choice >= election.choices.length) revert InvalidChoice(choice);
        if (weight == 0) revert ZeroWeight(electionId);
        if (nullifier == bytes32(0)) revert ZeroNullifier();

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = _bindChoiceWeight(choice, weight);
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        nullifierRegistry.spendNullifier(electionId, nullifier);
        _chainBallot(election, electionId, nullifier, input[3]);
        unchecked {
            election.tallies[choice] += weight;
            ++election.totalVotes;
        }
        emit BallotCast(electionId, nullifier, choice);
        emit WeightedBallotCast(electionId, nullifier, choice, weight);
    }

    /// @notice Lend one vote to another registered voter.
    /// @dev Only for single-choice elections (`createElection`): the
    ///   delegator proves membership with a proof whose fourth public
    ///   input is the delegate's identity commitment — the same
    ///   "fourth input is the statement payload" pattern the ballot
    ///   functions use (choice, approval bitmask, packed ranking,
    ///   bound choice-weight). A production circuit needs a
    ///   delegation statement proving exactly that (see the README's
    ///   honest-limitations section — the placeholder trusted-setup
    ///   key already covers the whole verifier the same way).
    ///   Delegation is allowed from creation until the voting window
    ///   closes, so a voter can delegate before the window opens or
    ///   mid-vote — but never after the vote is cast: the delegate
    ///   redeems the delegation by casting, and a delegation that
    ///   arrives after the delegate already voted stays redeemable
    ///   only until the delegator revokes it (the delegate's nullifier
    ///   is spent, so `castDelegatedVote` cannot run twice). The
    ///   delegation spends NO nullifier yet: the delegator keeps the
    ///   vote until redemption, and `revokeDelegation` hands it back.
    ///   While a delegation stands, the delegator's direct ballot
    ///   reverts (`VoteIsDelegated`) — one vote, one count, either
    ///   through the delegate or directly, never both. Delegating
    ///   twice without revoking reverts (`AlreadyDelegated`); the
    ///   delegate must be a real commitment, never zero.
    function delegateVote(
        uint256 electionId,
        bytes32 nullifier,
        bytes32 delegateCommitment,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (paused) revert VotingIsPaused();
        if (election.mode != VotingMode.Single) revert WrongVotingMode(electionId);
        if (block.timestamp > election.votingEnd) revert VotingClosed(electionId);
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        if (delegateCommitment == bytes32(0)) revert InvalidDelegate();
        if (nullifierRegistry.isSpent(electionId, nullifier)) {
            revert BallotAlreadyCast(electionId, nullifier);
        }
        if (_delegations[electionId][nullifier] != bytes32(0)) revert AlreadyDelegated(electionId, nullifier);

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = uint256(delegateCommitment);
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        _delegations[electionId][nullifier] = delegateCommitment;
        emit VoteDelegated(electionId, nullifier, delegateCommitment);
    }

    /// @notice Take a lent-out vote back before the delegate redeems it.
    /// @dev The delegator proves membership again — same proof shape
    ///   as `delegateVote`, with a zero fourth input (no delegate) —
    ///   then the record is deleted and the voter can vote directly
    ///   again. Revoking a redeemed delegation reverts
    ///   (`DelegationRedeemed`): the vote is already cast and the
    ///   nullifier spent, so there is nothing left to take back.
    ///   Revoking needs no window: it casts nothing, so the pause
    ///   does not block it and it runs even after the window closes,
    ///   as long as the election has not finalized. Revoking a vote
    ///   that was never delegated reverts (`NoDelegation`).
    function revokeDelegation(
        uint256 electionId,
        bytes32 nullifier,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        if (_delegations[electionId][nullifier] == bytes32(0)) revert NoDelegation(electionId, nullifier);
        if (_delegationRedeemed[electionId][nullifier]) revert DelegationRedeemed(electionId, nullifier);

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = 0;
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        delete _delegations[electionId][nullifier];
        emit DelegationRevoked(electionId, nullifier);
    }

    /// @notice Cast one ballot for yourself plus every vote delegated to you.
    /// @dev Only for single-choice elections. The delegate proves
    ///   membership with a proof whose fourth public input binds the
    ///   choice to their own commitment
    ///   (`_bindChoiceDelegate`) — the proof covers exactly the
    ///   (choice, delegate) pair being cast, so a proof made for one
    ///   delegate cannot be replayed by another. Each listed
    ///   delegator nullifier must hold a live delegation to this
    ///   delegate's commitment, unredeemed: the loop marks it
    ///   redeemed and spends the delegator's nullifier, so the
    ///   delegator can neither vote directly nor be redeemed twice.
    ///   The delegate's own ballot is chained and counted first,
    ///   then each delegated ballot in list order, so the ballot
    ///   chain and `totalVotes` stay sequential and the auditor's
    ///   recomputation from `BallotCast` events still matches:
    ///   every delegated ballot chains on its counted choice (not
    ///   the bound proof input — the binding lives in the
    ///   `DelegatedVotesCast` event and the delegation records).
    ///   A delegation to the delegate's own nullifier reverts
    ///   (`SelfDelegation`): self-delegation would count one voter
    ///   twice. At least one delegator is required — a delegate with
    ///   nothing to redeem casts with `castVote` instead — and the
    ///   list is capped at `MAX_DELEGATED_PER_BALLOT` (redeem a
    ///   larger delegation across several calls).
    function castDelegatedVote(
        uint256 electionId,
        bytes32 nullifier,
        bytes32 delegateCommitment,
        bytes32[] calldata delegatorNullifiers,
        uint256 choice,
        uint256[2] calldata proofA,
        uint256[2][2] calldata proofB,
        uint256[2] calldata proofC
    ) external {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (paused) revert VotingIsPaused();
        if (election.mode != VotingMode.Single) revert WrongVotingMode(electionId);
        if (block.timestamp < election.votingStart) revert VotingNotOpen(electionId);
        if (block.timestamp > election.votingEnd) revert VotingClosed(electionId);
        if (choice >= election.choices.length) revert InvalidChoice(choice);
        if (nullifier == bytes32(0)) revert ZeroNullifier();
        if (delegateCommitment == bytes32(0)) revert InvalidDelegate();
        if (delegatorNullifiers.length == 0 || delegatorNullifiers.length > MAX_DELEGATED_PER_BALLOT) {
            revert TooManyDelegatedBallots(delegatorNullifiers.length);
        }

        uint256[] memory input = new uint256[](4);
        input[0] = uint256(election.voterRoot);
        input[1] = uint256(nullifier);
        input[2] = electionId;
        input[3] = _bindChoiceDelegate(choice, delegateCommitment);
        if (!election.verifier.verifyProof(proofA, proofB, proofC, input)) revert InvalidProof(electionId);

        nullifierRegistry.spendNullifier(electionId, nullifier);
        _chainBallot(election, electionId, nullifier, choice);
        unchecked {
            ++election.tallies[choice];
            ++election.totalVotes;
        }
        emit BallotCast(electionId, nullifier, choice);

        for (uint256 i = 0; i < delegatorNullifiers.length; ++i) {
            bytes32 delegatorNullifier = delegatorNullifiers[i];
            if (delegatorNullifier == bytes32(0)) revert ZeroNullifier();
            if (delegatorNullifier == nullifier) revert SelfDelegation(electionId);
            if (_delegations[electionId][delegatorNullifier] != delegateCommitment) {
                revert WrongDelegate(electionId, delegatorNullifier);
            }
            if (_delegationRedeemed[electionId][delegatorNullifier]) {
                revert DelegationRedeemed(electionId, delegatorNullifier);
            }
            _delegationRedeemed[electionId][delegatorNullifier] = true;
            nullifierRegistry.spendNullifier(electionId, delegatorNullifier);
            _chainBallot(election, electionId, delegatorNullifier, choice);
            unchecked {
                ++election.tallies[choice];
                ++election.totalVotes;
            }
            emit BallotCast(electionId, delegatorNullifier, choice);
        }
        emit DelegatedVotesCast(electionId, nullifier, delegatorNullifiers.length);
    }

    /// @notice The delegate a nullifier's vote is lent to, or zero.
    /// @dev A zero return means no outstanding delegation — either
    ///   the voter never delegated, or they revoked it. A redeemed
    ///   delegation still returns its delegate (see
    ///   `delegationRedeemed`): the record is the audit trail.
    function delegationOf(uint256 electionId, bytes32 nullifier) external view returns (bytes32) {
        if (_elections[electionId].votingEnd == 0) revert ElectionNotFound(electionId);
        return _delegations[electionId][nullifier];
    }

    /// @notice Whether a nullifier's delegation has been redeemed.
    /// @dev False when there is no delegation at all — read
    ///   `delegationOf` first to tell "never delegated" from
    ///   "delegated, not yet redeemed".
    function delegationRedeemed(uint256 electionId, bytes32 nullifier) external view returns (bool) {
        if (_elections[electionId].votingEnd == 0) revert ElectionNotFound(electionId);
        return _delegationRedeemed[electionId][nullifier];
    }

    /// @notice Bind a (choice, delegate) pair into one field element.
    /// @dev The fourth public input of a delegated ballot's proof:
    ///   the keccak256 hash of the pair, reduced modulo the alt_bn128
    ///   scalar field so it is always a valid field element for
    ///   `Groth16Verifier` — the same construction as
    ///   `_bindChoiceWeight`. The off-chain tool mirrors this exactly
    ///   (see `tools/voter_tool.py: bind_choice_delegate`).
    function _bindChoiceDelegate(uint256 choice, bytes32 delegateCommitment) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(choice, delegateCommitment))) % SCALAR_FIELD;
    }

    /// @notice Bind a (choice, weight) pair into one field element.
    /// @dev The fourth public input of a weighted ballot's proof: the
    ///   keccak256 hash of the pair, reduced modulo the alt_bn128
    ///   scalar field so it is always a valid field element for
    ///   `Groth16Verifier` (a raw keccak hash can exceed the field).
    ///   The reduction does not weaken the binding: finding another
    ///   pair with the same residue is as hard as finding a keccak
    ///   preimage. The off-chain tool mirrors this exactly (see
    ///   `tools/voter_tool.py: bind_choice_weight`).
    function _bindChoiceWeight(uint256 choice, uint256 weight) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(choice, weight))) % SCALAR_FIELD;
    }

    /// @notice Validate a ranking and pack it into one uint256.
    /// @dev The ranking must be a permutation of `0 .. n - 1`. Each
    ///   choice occupies 4 bits, top rank in the lowest nibble, so at
    ///   most 16 choices fit (the election cap). Duplicates are caught
    ///   with a seen-bitmask — a repeated choice sets a bit twice.
    function _packRanking(uint256[] calldata ranking, uint256 choiceCount) internal pure returns (uint256 packed) {
        if (ranking.length != choiceCount) revert InvalidRanking();
        uint256 seen;
        for (uint256 i = 0; i < ranking.length; ++i) {
            uint256 choice = ranking[i];
            if (choice >= choiceCount) revert InvalidRanking();
            uint256 bit = 1 << choice;
            if (seen & bit != 0) revert InvalidRanking();
            seen |= bit;
            packed |= choice << (4 * i);
        }
    }

    /// @notice Finalize an election after its voting window has ended.
    /// @dev Finalization is one-way: results become immutable. The
    ///   winner is the first choice with the highest tally (ties go to
    ///   the earliest-listed choice).
    function finalize(uint256 electionId) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (block.timestamp < election.votingEnd) revert VotingNotEnded(electionId);
        // The challenge window runs from the close of voting until
        // votingEnd + challengePeriod: finalization waits for it so
        // auditors get their cooling-off time. A zero period
        // finalizes the moment voting ends, exactly as before.
        uint256 finalizeAt = election.votingEnd + election.challengePeriod;
        if (block.timestamp < finalizeAt) revert ChallengeWindowOpen(electionId, finalizeAt);
        if (election.totalVotes < election.quorum) {
            revert QuorumNotMet(electionId, election.totalVotes, election.quorum);
        }
        election.finalized = true;
        uint256 winner = _winningChoice(election);
        emit ElectionFinalized(electionId, winner, election.tallies[winner]);
    }

    /// @notice Anchor a finalized election's result on-chain.
    /// @dev Owner-only, once, after `finalize`: stores the hash of
    ///   the finalized result (see `computeAttestationHash`) and
    ///   emits it, so anyone holding the exported result can check
    ///   it against the chain. One-shot because the finalized state
    ///   it hashes is immutable — a second attestation would hash
    ///   the same state and prove nothing new. Attesting before
    ///   finalization reverts (`NotFinalized`): the tally is still
    ///   moving, so there is no result to anchor yet.
    function attestResults(uint256 electionId) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (!election.finalized) revert NotFinalized(electionId);
        if (_attestations[electionId] != bytes32(0)) revert ResultsAlreadyAttested(electionId);
        bytes32 resultsHash = computeAttestationHash(
            electionId,
            uint8(election.mode),
            election.voterRoot,
            election.tallies,
            election.totalVotes,
            _winningChoice(election),
            election.quorum
        );
        _attestations[electionId] = resultsHash;
        emit ResultsAttested(electionId, resultsHash);
    }

    /// @notice The attestation hash of a finalized result.
    /// @dev `keccak256(abi.encode(electionId, mode, voterRoot,
    ///   tallies, totalVotes, winningChoice, quorum))` — the mode
    ///   is the `VotingMode` enum value (0 single, 1 approval,
    ///   2 ranked, 3 weighted) and the tallies are the finalized
    ///   on-chain tallies, so the hash binds the result to the exact
    ///   rules it was counted under and the voter set it was counted
    ///   from. The off-chain tool mirrors this layout exactly (see
    ///   `tools/voter_tool.py: compute_attestation_hash`), and the
    ///   export carries the mode and the stored hash so the auditor
    ///   can recompute and compare without touching the chain.
    function computeAttestationHash(
        uint256 electionId,
        uint8 mode,
        bytes32 voterRoot,
        uint256[] memory tallies,
        uint256 totalVotes,
        uint256 winningChoice,
        uint256 quorum
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(electionId, mode, voterRoot, tallies, totalVotes, winningChoice, quorum));
    }

    /// @notice One election's stored results attestation, or
    ///   `bytes32(0)` when it has not been attested yet.
    function attestationOf(uint256 electionId) external view returns (bytes32) {
        if (_elections[electionId].votingEnd == 0) revert ElectionNotFound(electionId);
        return _attestations[electionId];
    }

    /// @notice The genesis head of an election's ballot chain.
    /// @dev `keccak256(abi.encode("ZkVoting.ballotChain",
    ///   electionId))` — domain-separated and unique per election,
    ///   and deliberately independent of the voter root, so a
    ///   pre-open root fix changes no ballot and leaves the chain
    ///   intact. The off-chain tool mirrors this exactly (see
    ///   `tools/voter_tool.py: compute_ballot_chain_genesis`).
    function computeBallotChainGenesis(uint256 electionId) public pure returns (bytes32) {
        return keccak256(abi.encode("ZkVoting.ballotChain", electionId));
    }

    /// @notice One step of an election's ballot chain.
    /// @dev `keccak256(abi.encodePacked(prevHead, nullifier,
    ///   voteData))` — all three inputs are fixed 32-byte values, so
    ///   the packed encoding is unambiguous. `voteData` is the
    ///   ballot's fourth public input (choice, approval bitmask,
    ///   packed ranking, or bound choice-weight value), so the step
    ///   commits to exactly what the proof bound the ballot to — with
    ///   one exception: a delegated ballot chains on its counted
    ///   choice (see `castDelegatedVote`), because the auditor
    ///   recomputes the chain from `BallotCast` events, which carry
    ///   only the choice. The off-chain tool mirrors this exactly (see
    ///   `tools/voter_tool.py: compute_ballot_chain_step`).
    function computeBallotChainStep(bytes32 prevHead, bytes32 nullifier, uint256 voteData)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(prevHead, nullifier, voteData));
    }

    /// @notice Extend one election's ballot chain with a cast ballot.
    /// @dev The ballot's index is `totalVotes` before the increment —
    ///   the 0-based position of the ballot in cast order — so the
    ///   emitted `BallotChained` event orders the chain for an
    ///   auditor replaying it from events alone.
    function _chainBallot(Election storage election, uint256 electionId, bytes32 nullifier, uint256 voteData) internal {
        bytes32 newHead = computeBallotChainStep(election.ballotChainHead, nullifier, voteData);
        election.ballotChainHead = newHead;
        emit BallotChained(electionId, election.totalVotes, newHead);
    }

    /// @notice The head of one election's ballot chain — the genesis
    ///   hash when no ballot has been cast yet.
    /// @dev The head is not part of `getElection`'s tuple — read it
    ///   here. (Eleven return values overflow the EVM stack, so the
    ///   head gets its own getter, like the pinned verifier.)
    function ballotChainHeadOf(uint256 electionId) external view returns (bytes32) {
        if (_elections[electionId].votingEnd == 0) revert ElectionNotFound(electionId);
        return _elections[electionId].ballotChainHead;
    }

    /// @notice Halt ballot casting across every election.
    /// @dev Owner-only, one-way until `unpause`. All four cast
    ///   functions revert while paused; everything already cast
    ///   stays in the tally, and finalize / cancel / extend /
    ///   attest keep working — the pause freezes new ballots, not
    ///   the election lifecycle. Pausing an already-paused contract
    ///   reverts (`AlreadyPaused`) so a double-pause cannot hide a
    ///   missed resume in the operator log.
    function pause() external onlyOwner {
        if (paused) revert AlreadyPaused();
        paused = true;
        emit VotingPaused();
    }

    /// @notice Resume ballot casting after a pause.
    /// @dev Owner-only. The voting windows kept running in real
    ///   time while paused, so the authority should extend any
    ///   window the pause cut short before resuming — otherwise
    ///   voters return to an election that has already closed.
    ///   Unpausing a contract that is not paused reverts
    ///   (`NotPaused`).
    function unpause() external onlyOwner {
        if (!paused) revert NotPaused();
        paused = false;
        emit VotingResumed();
    }

    /// @notice Cancel an election before it finalizes.
    /// @dev One-way: a cancelled election accepts no further ballots and
    ///   can never finalize. Used when an election was created with the
    ///   wrong choices or window — cancelling is safer than letting a
    ///   broken election run to a meaningless result. A wrong voter
    ///   root is fixed with `setElectionVoterRoot` instead while the
    ///   election has not opened yet; cancel is the recovery once
    ///   voting has started. Ballots already cast stay in the tally
    ///   for the record, but the election has no winner.
    function cancelElection(uint256 electionId) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert AlreadyCancelled(electionId);
        election.cancelled = true;
        emit ElectionCancelled(electionId);
    }

    /// @notice Extend an election's voting window to a later end time.
    /// @dev Only forward, only while voting is still open, never after
    ///   finalize or cancel. Used when turnout is low and the authority
    ///   wants to give voters more time — the end can only move later,
    ///   never earlier, so no cast ballot is ever cut off.
    function extendVotingWindow(uint256 electionId, uint256 newVotingEnd) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (newVotingEnd <= election.votingEnd || block.timestamp >= election.votingEnd) {
            revert InvalidExtension(electionId);
        }
        election.votingEnd = newVotingEnd;
        emit VotingWindowExtended(electionId, newVotingEnd);
    }

    /// @notice Point the voting contract at a new proof verifier.
    /// @dev This changes the DEFAULT verifier: only elections created
    ///   after the call pin it (or pass `address(0)`). Elections
    ///   already created keep the verifier they were pinned with, so
    ///   a circuit upgrade never strands in-flight ballots. To change
    ///   one election's verifier before it opens, use
    ///   `setElectionVerifier`.
    function setVerifier(IVerifier verifier_) external onlyOwner {
        if (address(verifier_) == address(0)) revert ZeroAddress();
        verifier = verifier_;
        emit VerifierUpdated(address(verifier_));
    }

    /// @notice Replace one election's pinned verifier before it opens.
    /// @dev Only before `votingStart`: once ballots can be cast the
    ///   verifier is frozen, so voters' proofs are never invalidated
    ///   mid-election. Used to fix a misconfigured pin, or to move an
    ///   election onto a newer circuit version while it is still
    ///   being set up.
    function setElectionVerifier(uint256 electionId, IVerifier verifier_) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (block.timestamp >= election.votingStart) revert VotingAlreadyOpen(electionId);
        if (address(verifier_) == address(0)) revert ZeroAddress();
        election.verifier = verifier_;
        emit ElectionVerifierUpdated(electionId, address(verifier_));
    }

    /// @notice Replace one election's voter root before it opens.
    /// @dev Only before `votingStart`: once ballots can be cast the
    ///   root is frozen, so voters' proofs are never invalidated
    ///   mid-election. The fix window closes exactly when the first
    ///   ballot could arrive, so no cast ballot is ever stranded by
    ///   a root change — that is why this is safe where a mid-voting
    ///   swap would not be. Used to correct a root built from a stale
    ///   voter set (registrations that landed after the snapshot, a
    ///   revoked voter still in the root), or to add late-registered
    ///   voters to an election that has not opened yet. The new root
    ///   must be non-zero; it is the operator's job to cross-check it
    ///   against the voter set (see `docs/operator-runbook.md` step 2)
    ///   before calling — the contract cannot tell a correct root
    ///   from a wrong one, only a zero one.
    function setElectionVoterRoot(uint256 electionId, bytes32 newVoterRoot) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert ElectionIsCancelled(electionId);
        if (block.timestamp >= election.votingStart) revert VotingAlreadyOpen(electionId);
        if (newVoterRoot == bytes32(0)) revert ZeroVoterRoot();
        election.voterRoot = newVoterRoot;
        emit ElectionVoterRootUpdated(electionId, newVoterRoot);
    }

    /// @notice Set one election's challenge period before it opens.
    /// @dev Only before `votingStart`: once ballots can be cast the
    ///   period is frozen, so the finalize time voters were promised
    ///   cannot move after they have voted. `0` means no delay (the
    ///   default) — setting it back to 0 clears the delay. Capped at
    ///   `MAX_CHALLENGE_PERIOD` (365 days): beyond that the delay
    ///   stops being a cooling-off window and becomes a finalization
    ///   lock-up, and the cap keeps `votingEnd + challengePeriod`
    ///   overflow-free in `finalize`.
    function setChallengePeriod(uint256 electionId, uint256 challengePeriod) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert AlreadyCancelled(electionId);
        if (block.timestamp >= election.votingStart) revert VotingAlreadyOpen(electionId);
        if (challengePeriod > MAX_CHALLENGE_PERIOD) revert ChallengePeriodTooLong(challengePeriod);
        election.challengePeriod = challengePeriod;
        emit ChallengePeriodUpdated(electionId, challengePeriod);
    }

    /// @notice Set one election's minimum-turnout quorum before it opens.
    /// @dev Only before `votingStart`: once ballots can be cast the
    ///   quorum is frozen, so voters are never judged against a bar
    ///   that moved mid-election. `0` means no requirement (the
    ///   default) — setting it back to 0 clears the requirement.
    ///   `finalize` reverts while `totalVotes < quorum`; the
    ///   authority's recovery is `extendVotingWindow` to collect
    ///   more ballots, and the escape hatch is `cancelElection`.
    function setQuorum(uint256 electionId, uint256 quorum) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert AlreadyCancelled(electionId);
        if (block.timestamp >= election.votingStart) revert VotingAlreadyOpen(electionId);
        election.quorum = quorum;
        emit QuorumUpdated(electionId, quorum);
    }

    /// @notice Declare how many voters one election's root covers.
    /// @dev Only before `votingStart`: once ballots can be cast the
    ///   count is frozen, like the quorum — a turnout denominator
    ///   that moved mid-election would let the authority rewrite the
    ///   headline stat after seeing the ballots. `0` means
    ///   undeclared (the default) — setting it back to 0 clears the
    ///   declaration. The count never gates voting or finalization:
    ///   the voter root is the only admission check, so a wrong
    ///   count can only misstate the turnout stat, never strand a
    ///   ballot. The auditor's twelfth check compares the declared
    ///   count against the voter set it holds.
    function setRegisteredVoterCount(uint256 electionId, uint256 registeredVoterCount) external onlyOwner {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.finalized) revert AlreadyFinalized(electionId);
        if (election.cancelled) revert AlreadyCancelled(electionId);
        if (block.timestamp >= election.votingStart) revert VotingAlreadyOpen(electionId);
        election.registeredVoterCount = registeredVoterCount;
        emit RegisteredVoterCountUpdated(electionId, registeredVoterCount);
    }

    /// @notice One election's declared registered-voter count (0 = undeclared).
    /// @dev The count is not part of `getElection`'s tuple — read it
    ///   here. (Eleven return values overflow the EVM stack, so the
    ///   count gets its own getter, like the pinned verifier.)
    function registeredVoterCountOf(uint256 electionId) external view returns (uint256) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.registeredVoterCount;
    }

    /// @notice One election's turnout: ballots cast, declared
    ///   registered voters, turnout in basis points.
    /// @dev Basis points round down (`totalVotes * 10000 /
    ///   registeredVoterCount`): 3 of 10 is 3000 (30.00%), 1 of 3
    ///   is 3333. An undeclared count (0) reports 0 bps rather than
    ///   reverting — there is no denominator to divide by, and a
    ///   view that reverts on an undeclared election would break
    ///   dashboards listing elections that never declared. A count
    ///   understated below the ballots cast reports over 10000 bps:
    ///   the overrun is honest, not capped — it is the signal that
    ///   the declared count disagrees with the ballots. In ranked
    ///   and approval elections `totalVotes` still counts ballots,
    ///   not points or approvals, so turnout is comparable across
    ///   modes. The tally kind does not matter here — only how many
    ///   voters showed up.
    function turnoutOf(uint256 electionId)
        external
        view
        returns (uint256 totalVotes, uint256 registeredVoterCount, uint256 turnoutBps)
    {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        totalVotes = election.totalVotes;
        registeredVoterCount = election.registeredVoterCount;
        turnoutBps = registeredVoterCount == 0 ? 0 : (totalVotes * 10000) / registeredVoterCount;
    }

    /// @notice One election's live leader, with its margin over the runner-up.
    /// @dev The leader is the first choice with the highest tally
    ///   (ties go to the earliest-listed choice, like `results`);
    ///   the runner-up is the highest tally among the rest, so a
    ///   two-way tie at the top reports a margin of 0. The margin is
    ///   in tally units — ballots in single/approval mode, Borda
    ///   points in ranked mode, weight in weighted mode — so it is
    ///   only comparable within one election. Before any ballot the
    ///   leader is choice 0 with 0 votes and a 0 margin; the view
    ///   never reverts on an empty election, only on an unknown one.
    function leaderOf(uint256 electionId)
        external
        view
        returns (uint256 leader, uint256 leaderVotes, uint256 runnerUpVotes, uint256 margin)
    {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        leader = _winningChoice(election);
        leaderVotes = election.tallies[leader];
        for (uint256 i = 0; i < election.tallies.length; ++i) {
            if (i != leader && election.tallies[i] > runnerUpVotes) runnerUpVotes = election.tallies[i];
        }
        margin = leaderVotes - runnerUpVotes;
    }

    /// @notice The top-k choices by tally, in rank order, with their tallies.
    /// @dev Multi-winner elections (a council, a shortlist) need more
    ///   than the single winner `results` reports: the top k choices
    ///   by tally, ties broken toward the earliest-listed choice,
    ///   like `leaderOf`. The tally kind is the election's own —
    ///   ballots in single/approval mode, Borda points in ranked
    ///   mode, weight in weighted mode — so the ranking is only
    ///   comparable within one election. `topWinners` with k = 1 is
    ///   the winner; k equal to the choice count returns the full
    ///   ranking. A view, so it never changes state and works before
    ///   finalization too — a dashboard can watch the race live.
    ///   `k` must be between 1 and the choice count (`InvalidTopK`).
    function topWinners(uint256 electionId, uint256 k)
        external
        view
        returns (uint256[] memory winners, uint256[] memory votes)
    {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        uint256 n = election.tallies.length;
        if (k == 0 || k > n) revert InvalidTopK(k);
        winners = new uint256[](k);
        votes = new uint256[](k);
        // Selection sort: each pass picks the highest tally among the
        // choices not yet picked (a strict `>` keeps the earliest
        // choice on a tie), then marks it taken. The stored tallies
        // never move — only the `taken` flags change.
        bool[] memory taken = new bool[](n);
        for (uint256 slot = 0; slot < k; ++slot) {
            uint256 best = n;
            for (uint256 i = 0; i < n; ++i) {
                if (taken[i]) continue;
                if (best == n || election.tallies[i] > election.tallies[best]) best = i;
            }
            taken[best] = true;
            winners[slot] = best;
            votes[slot] = election.tallies[best];
        }
    }

    /// @notice The verifier pinned to one election.
    function electionVerifier(uint256 electionId) external view returns (IVerifier) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.verifier;
    }

    /// @notice One election's voting mode (Single, Approval, Ranked or Weighted).
    /// @dev The mode is not part of `getElection`'s tuple — read it
    ///   here. (Eleven return values overflow the EVM stack, so the
    ///   mode gets its own getter, like the pinned verifier.)
    function electionMode(uint256 electionId) external view returns (VotingMode) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.mode;
    }

    /// @notice One election's minimum-turnout quorum (0 = no requirement).
    /// @dev The quorum is not part of `getElection`'s tuple — read it
    ///   here. (Eleven return values overflow the EVM stack, so the
    ///   quorum gets its own getter, like the pinned verifier.)
    function quorumOf(uint256 electionId) external view returns (uint256) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.quorum;
    }

    /// @notice Whether one election has met its quorum so far.
    /// @dev A zero quorum is always met, so elections without a
    ///   requirement finalize exactly as before.
    function quorumMet(uint256 electionId) external view returns (bool) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.totalVotes >= election.quorum;
    }

    /// @notice One election's challenge period in seconds (0 = no delay).
    /// @dev The period is not part of `getElection`'s tuple — read it
    ///   here. (Eleven return values overflow the EVM stack, so the
    ///   period gets its own getter, like the pinned verifier.)
    function challengePeriodOf(uint256 electionId) external view returns (uint256) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.challengePeriod;
    }

    /// @notice The earliest time one election may be finalized.
    /// @dev `votingEnd + challengePeriod` — the end of the cooling-off
    ///   window. Before voting ends this is still the honest answer
    ///   (finalize reverts with `VotingNotEnded` until then anyway),
    ///   and after the window it is in the past, so a zero-period
    ///   election reports its own `votingEnd`.
    function finalizeAt(uint256 electionId) external view returns (uint256) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return election.votingEnd + election.challengePeriod;
    }

    /// @notice How many ranked ballots one ranked election holds.
    /// @dev The count always equals `totalVotes` for a ranked
    ///   election — one stored ballot per cast ballot — so an auditor
    ///   can check nothing was dropped before replaying the IRV count.
    function rankedBallotCount(uint256 electionId) external view returns (uint256) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.mode != VotingMode.Ranked) revert WrongVotingMode(electionId);
        return _rankedBallots[electionId].length;
    }

    /// @notice One stored ranked ballot, packed (4 bits per rank
    ///   position, top rank in the lowest nibble).
    /// @dev The packing is the same value `castRankedVote` binds into
    ///   the proof's fourth public input, so a ballot fetched here
    ///   can be checked against the `BallotCast` event directly.
    function rankedBallotAt(uint256 electionId, uint256 index) external view returns (uint256 packedRanking) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.mode != VotingMode.Ranked) revert WrongVotingMode(electionId);
        if (index >= _rankedBallots[electionId].length) revert BallotIndexOutOfRange(electionId, index);
        return _rankedBallots[electionId][index];
    }

    /// @notice Instant-runoff winner of a ranked election, recomputed
    ///   from the stored ballots.
    /// @dev A read-only second opinion on a ranked election: the
    ///   finalized winner (`results`) is still the Borda winner, and
    ///   the two can disagree — Borda rewards broad second-preference
    ///   support, IRV rewards first-preference majorities. Each round
    ///   counts every ballot's top surviving choice; a choice with
    ///   more than half the ballots wins. Otherwise the lowest-tally
    ///   choice is eliminated and the round repeats, with the
    ///   eliminated choice's ballots flowing to their next surviving
    ///   preference. Ties for lowest are broken by eliminating the
    ///   highest-index choice among the tied lowest, so the result is
    ///   deterministic for a fixed ballot set. `rounds` is the number
    ///   of counting rounds run (1 when a choice wins a first-round
    ///   majority). Reverts when the election has no ballots yet
    ///   (`NoBallots`) or is not a ranked election (`WrongVotingMode`).
    ///   Gas note: this is a view over every stored ballot, so it is
    ///   for operators and auditors calling off-chain, not for
    ///   on-chain finalization — a very large ranked election would
    ///   be expensive to replay inside a transaction.
    function irvWinner(uint256 electionId) external view returns (uint256 winner, uint256 rounds) {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        if (election.mode != VotingMode.Ranked) revert WrongVotingMode(electionId);
        uint256 total = election.totalVotes;
        if (total == 0) revert NoBallots(electionId);
        uint256 n = election.choices.length;
        uint256[] storage ballots = _rankedBallots[electionId];
        bool[] memory eliminated = new bool[](n);
        uint256[] memory counts = new uint256[](n);
        uint256 remaining = n;
        while (true) {
            ++rounds;
            for (uint256 i = 0; i < n; ++i) {
                counts[i] = 0;
            }
            for (uint256 b = 0; b < ballots.length; ++b) {
                uint256 packed = ballots[b];
                for (uint256 r = 0; r < n; ++r) {
                    uint256 choice = (packed >> (4 * r)) & 0xF;
                    if (!eliminated[choice]) {
                        ++counts[choice];
                        break;
                    }
                }
            }
            for (uint256 i = 0; i < n; ++i) {
                if (!eliminated[i] && counts[i] * 2 > total) return (i, rounds);
            }
            uint256 lowest = type(uint256).max;
            uint256 victim;
            for (uint256 i = 0; i < n; ++i) {
                if (eliminated[i]) continue;
                if (counts[i] <= lowest) {
                    lowest = counts[i];
                    victim = i;
                }
            }
            eliminated[victim] = true;
            --remaining;
            if (remaining == 1) {
                for (uint256 i = 0; i < n; ++i) {
                    if (!eliminated[i]) return (i, rounds);
                }
            }
        }
    }

    /// @notice Number of elections created so far.
    function electionCount() external view returns (uint256) {
        return _nextElectionId - 1;
    }

    /// @notice Election ids in creation order, paginated.
    /// @dev Election ids are dense from 1 to `electionCount()` — an
    ///   election is never deleted — so a page is just a slice of
    ///   that range: `getElectionIds(0, electionCount())` lists every
    ///   election. An offset at or past the end returns an empty
    ///   array, and a limit that runs past the end is clamped to the
    ///   elections that exist. The pagination keeps the call cheap
    ///   for dashboards and operator scripts listing many elections:
    ///   a full `getElection` per id is a separate call, so callers
    ///   page the ids first and fetch details only for the ones they
    ///   need. The offset is 0-based (`offset 0` starts at id 1).
    function getElectionIds(uint256 offset, uint256 limit) external view returns (uint256[] memory ids) {
        uint256 count = _nextElectionId - 1;
        if (offset >= count) return new uint256[](0);
        uint256 remaining = count - offset;
        uint256 size = limit < remaining ? limit : remaining;
        ids = new uint256[](size);
        for (uint256 i = 0; i < size; ++i) {
            ids[i] = offset + 1 + i;
        }
    }

    /// @notice Full details of one election.
    /// @dev The pinned verifier is not part of this tuple — read it
    ///   with `electionVerifier`. (Eleven return values overflow the
    ///   EVM stack, so the verifier gets its own getter.)
    function getElection(uint256 electionId)
        external
        view
        returns (
            string memory title,
            string[] memory choices,
            bytes32 voterRoot,
            uint256 registrationDeadline,
            uint256 votingStart,
            uint256 votingEnd,
            bool finalized,
            bool cancelled,
            uint256[] memory tallies,
            uint256 totalVotes
        )
    {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return (
            election.title,
            election.choices,
            election.voterRoot,
            election.registrationDeadline,
            election.votingStart,
            election.votingEnd,
            election.finalized,
            election.cancelled,
            election.tallies,
            election.totalVotes
        );
    }

    /// @notice The tally of one election, plus its winner.
    /// @dev The winner is meaningful only after finalization; before
    ///   that it is the current leader.
    function results(uint256 electionId)
        external
        view
        returns (uint256[] memory tallies, uint256 totalVotes, uint256 winningChoice, bool finalized)
    {
        Election storage election = _elections[electionId];
        if (election.votingEnd == 0) revert ElectionNotFound(electionId);
        return (election.tallies, election.totalVotes, _winningChoice(election), election.finalized);
    }

    /// @notice First choice with the highest tally (ties -> earliest).
    function _winningChoice(Election storage election) internal view returns (uint256 winner) {
        uint256 best = 0;
        for (uint256 i = 1; i < election.tallies.length; ++i) {
            if (election.tallies[i] > election.tallies[best]) best = i;
        }
        return best;
    }
}
