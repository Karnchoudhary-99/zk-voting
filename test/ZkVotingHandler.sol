// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title ZkVotingHandler — stateful fuzz driver for the voting system
/// @notice Drives the whole system (registry + elections + ballots) with
///   guarded actions only: every action checks its preconditions and
///   returns early when they are not met, so the invariant run never
///   reverts on purpose (`fail_on_revert = true`). The handler mirrors
///   the on-chain state in ghost variables the invariant assertions read.
///
///   Identities come from a fixed pool of 8. Each identity has fixed
///   secrets, so its commitment and per-election nullifier are
///   deterministic — the same identity voting twice in one election
///   reuses the same nullifier, which is exactly the double vote the
///   system must reject.
contract ZkVotingHandler is Test {
    /// @notice Number of identities in the fixed pool.
    uint256 public constant IDENTITY_COUNT = 8;

    MockVerifier public verifier;
    /// @notice Second mock verifier: some elections pin this one, so
    ///   the fuzz exercises per-election verifier pinning.
    MockVerifier public verifierB;
    NullifierRegistry public nullifiers;
    VoterRegistry public registry;
    ZkVoting public voting;

    /// @notice Registered commitments, in registration order (mirrors the registry).
    bytes32[] public registeredList;
    /// @notice commitment => registered (ghost copy of the registry set).
    mapping(bytes32 => bool) public ghostRegistered;

    /// @notice electionId => voter commitments snapshotted at creation.
    mapping(uint256 => bytes32[]) public electionVoters;
    /// @notice electionId => number of choices.
    mapping(uint256 => uint256) public ghostChoiceCount;
    /// @notice electionId => choice => ghost tally.
    mapping(uint256 => mapping(uint256 => uint256)) public ghostTallies;
    /// @notice electionId => ghost total votes.
    mapping(uint256 => uint256) public ghostTotalVotes;
    /// @notice electionId => nullifier => spent (ghost copy).
    mapping(uint256 => mapping(bytes32 => bool)) public ghostSpent;
    /// @notice electionId => ghost spent-nullifier count.
    mapping(uint256 => uint256) public ghostSpentCount;
    /// @notice electionId => nullifiers spent, in spend order (for cross-election checks).
    mapping(uint256 => bytes32[]) public electionSpentList;
    /// @notice electionId => finalized (ghost copy).
    mapping(uint256 => bool) public ghostFinalized;
    /// @notice electionId => choice => tally at finalize time.
    mapping(uint256 => mapping(uint256 => uint256)) public ghostFinalTallies;
    /// @notice electionId => voting window start.
    mapping(uint256 => uint256) public electionVotingStart;
    /// @notice electionId => voting window end.
    mapping(uint256 => uint256) public electionVotingEnd;
    /// @notice electionId => nullifier => delegate commitment (ghost
    ///   copy of `ZkVoting._delegations`). Zero means no outstanding
    ///   delegation — never delegated, or revoked after delegating.
    mapping(uint256 => mapping(bytes32 => bytes32)) public ghostDelegation;
    /// @notice electionId => nullifier => redeemed (ghost copy of
    ///   `ZkVoting._delegationRedeemed`). A redeemed delegation's
    ///   nullifier is spent, so the delegator can neither vote nor
    ///   revoke afterwards.
    mapping(uint256 => mapping(bytes32 => bool)) public ghostDelegationRedeemed;
    /// @notice electionId => cancelled (ghost copy).
    mapping(uint256 => bool) public ghostCancelled;
    /// @notice electionId => total votes frozen at cancel time.
    mapping(uint256 => uint256) public ghostCancelledTotalVotes;
    /// @notice electionId => voting window end at creation (ends only move forward).
    mapping(uint256 => uint256) public ghostCreatedEnd;
    /// @notice electionId => pinned verifier (ghost copy of the election's pin).
    mapping(uint256 => address) public ghostElectionVerifier;
    /// @notice electionId => true when the election pins verifierB.
    mapping(uint256 => bool) public ghostUsesVerifierB;
    /// @notice electionId => true when the election is approval mode.
    mapping(uint256 => bool) public ghostIsApproval;
    /// @notice electionId => true when the election is ranked mode.
    mapping(uint256 => bool) public ghostIsRanked;
    /// @notice electionId => true when the election is weighted mode.
    mapping(uint256 => bool) public ghostIsWeighted;
    /// @notice electionId => leaves snapshotted at creation: the bare
    ///   commitments, or the weighted leaves for weighted elections —
    ///   the actual inputs the voter root was computed from.
    mapping(uint256 => bytes32[]) public electionLeaves;
    /// @notice commitment => weight in weighted elections (ghost copy,
    ///   1-4 by pool index; see `weightOf`).
    mapping(bytes32 => uint256) public ghostWeight;
    /// @notice electionId => total weight cast so far (weighted only).
    mapping(uint256 => uint256) public ghostTotalWeight;
    /// @notice electionId => minimum-turnout quorum (ghost copy, 0 = none).
    mapping(uint256 => uint256) public ghostQuorum;
    /// @notice electionId => challenge period in seconds (ghost copy,
    ///   0 = no delay). Set before the window opens, frozen after.
    mapping(uint256 => uint256) public ghostChallengePeriod;
    /// @notice electionId => declared registered-voter count (ghost copy,
    ///   0 = undeclared). The turnout invariant reads this together
    ///   with the ghost total to recompute the expected basis points.
    mapping(uint256 => uint256) public ghostRegisteredVoterCount;
    /// @notice electionId => block.timestamp when the election was
    ///   finalized (ghost copy). The challenge-window invariant checks
    ///   finalization waited out `votingEnd + challengePeriod`.
    mapping(uint256 => uint256) public ghostFinalizedAt;
    /// @notice electionId => voter root (ghost copy). Set at creation
    ///   and updated by every legal `setElectionVoterRoot` fix, so the
    ///   invariant can catch a root the contract changed without a fix.
    mapping(uint256 => bytes32) public ghostVoterRoot;
    /// @notice electionId => attested (ghost copy of the one-shot
    ///   `attestResults` anchor).
    mapping(uint256 => bool) public ghostAttested;
    /// @notice electionId => ballot-chain head (ghost copy of the
    ///   on-chain head: genesis at creation, one step per ballot).
    mapping(uint256 => bytes32) public ghostBallotChainHead;
    /// @notice Ghost copy of the contract-wide pause flag: the
    ///   handler flips it with `togglePause` and every cast action
    ///   no-ops while it is set, mirroring the on-chain guard.
    bool public ghostPaused;
    /// @notice electionId => source election it was cloned from, or 0
    ///   when the election was created directly (not a clone). The
    ///   clone invariant reads this to check the clone's config
    ///   matches its source.
    mapping(uint256 => uint256) public cloneSourceOf;
    /// @notice electionId => the source's quorum at clone time. A
    ///   clone copies the quorum it is born with, but either election
    ///   may change its own quorum afterwards (before its window
    ///   opens), so the invariant compares the clone against this
    ///   snapshot — not the source's live quorum — and the mutators
    ///   below keep the snapshot in step when the clone itself is
    ///   the one changed.
    mapping(uint256 => uint256) public cloneQuorumSnapshot;
    /// @notice electionId => the source's challenge period at clone
    ///   time (same snapshot semantics as `cloneQuorumSnapshot`).
    mapping(uint256 => uint256) public cloneChallengeSnapshot;
    /// @notice electionId => the source's registered-voter count at
    ///   clone time (same snapshot semantics as `cloneQuorumSnapshot`).
    mapping(uint256 => uint256) public cloneRegisteredCountSnapshot;
    /// @notice electionId => the source's voter root at clone time
    ///   (same snapshot semantics as `cloneQuorumSnapshot`).
    mapping(uint256 => bytes32) public cloneRootSnapshot;
    /// @notice electionId => the source's pinned verifier at clone
    ///   time (same snapshot semantics as `cloneQuorumSnapshot`).
    mapping(uint256 => address) public cloneVerifierSnapshot;

    /// @notice Order of the alt_bn128 scalar field (see `ZkVoting`,
    ///   which holds the same constant): the weighted ballot's bound
    ///   value is a hash reduced modulo this.
    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @notice Number of elections created.
    uint256 public electionsCreated;
    /// @notice Number of handler actions executed (activity gauge).
    uint256 public actionsTaken;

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

    constructor() {
        verifier = new MockVerifier();
        verifierB = new MockVerifier();
        nullifiers = new NullifierRegistry();
        registry = new VoterRegistry();
        voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));
    }

    /// @notice Identity `i`'s secret (fixed pool, deterministic).
    function identitySecret(uint256 i) public pure returns (uint256) {
        return 0x1000 + i;
    }

    /// @notice Identity `i`'s nullifier secret (fixed pool, deterministic).
    function identityNullifierSecret(uint256 i) public pure returns (uint256) {
        return 0x2000 + i;
    }

    /// @notice Identity `i`'s registered commitment.
    function identityCommitment(uint256 i) public pure returns (bytes32) {
        return Identity.computeCommitment(identitySecret(i), identityNullifierSecret(i));
    }

    /// @notice Identity `i`'s nullifier for an election.
    function identityNullifier(uint256 i, uint256 electionId) public pure returns (bytes32) {
        return Identity.computeNullifier(identityNullifierSecret(i), electionId);
    }

    /// @notice Identity `i`'s weight in weighted elections (1-4).
    /// @dev Fixed per pool identity, so the same identity always votes
    ///   with the same weight — the weight bound into its leaf.
    function weightOf(uint256 i) public pure returns (uint256) {
        return 1 + (i % 4);
    }

    /// @notice Number of currently registered voters (ghost list length).
    function registeredListLength() external view returns (uint256) {
        return registeredList.length;
    }

    /// @notice Voter commitments snapshotted for an election (memory copy).
    function electionVoterList(uint256 electionId) external view returns (bytes32[] memory) {
        return electionVoters[electionId];
    }

    /// @notice Leaves snapshotted for an election (memory copy).
    function electionLeafList(uint256 electionId) external view returns (bytes32[] memory) {
        return electionLeaves[electionId];
    }

    /// @notice Nullifiers spent in an election, in spend order (memory copy).
    function electionSpentNullifiers(uint256 electionId) external view returns (bytes32[] memory) {
        return electionSpentList[electionId];
    }

    /// @notice Register one pooled identity (no-op if already registered).
    function registerVoter(uint256 seed) public {
        uint256 i = seed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (ghostRegistered[commitment]) return;
        registry.register(commitment);
        registeredList.push(commitment);
        ghostRegistered[commitment] = true;
        ghostWeight[commitment] = weightOf(i);
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Revoke one pooled identity (no-op if not registered).
    /// @dev Ghost list mirrors the registry's swap-and-pop exactly, so
    ///   enumeration order stays identical on both sides.
    function revokeVoter(uint256 seed) public {
        uint256 i = seed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!ghostRegistered[commitment]) return;
        registry.revoke(commitment);
        uint256 index = _indexOfGhost(commitment);
        uint256 lastIndex = registeredList.length - 1;
        if (index != lastIndex) {
            registeredList[index] = registeredList[lastIndex];
        }
        registeredList.pop();
        delete ghostRegistered[commitment];
        // The weight is NOT deleted: it is a property of the identity
        // (weightOf), not of the registration, and an election created
        // before the revoke still counts that identity's ballots at
        // the weight bound into its leaf.
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Create an election over the currently registered voters.
    function createElection(uint256 seed) public {
        if (registeredList.length == 0) return;
        uint256 choiceCount = 2 + (seed % 3);
        string[4] memory names = ["Choice A", "Choice B", "Choice C", "Choice D"];
        string[] memory choices = new string[](choiceCount);
        for (uint256 i = 0; i < choiceCount; ++i) {
            choices[i] = names[i];
        }
        // The elections split evenly across the four voting modes, so
        // the fuzz exercises single, approval, ranked and weighted
        // tally arithmetic (approval tallies can sum to more than the
        // ballot count; ranked tallies are Borda scores that sum to
        // totalVotes * n * (n - 1) / 2; weighted tallies are sums of
        // the weights cast).
        uint256 modeSeed = seed % 4;
        bool approval = modeSeed == 1;
        bool ranked = modeSeed == 2;
        bool weighted = modeSeed == 3;
        // A weighted election's root is over weighted leaves, not bare
        // commitments: each leaf binds its commitment to its weight.
        // The leaves are built from the same registered list, in the
        // same order, so the snapshot invariant can recompute the root
        // from `electionLeaves` for every mode.
        bytes32[] memory leaves = new bytes32[](registeredList.length);
        for (uint256 i = 0; i < registeredList.length; ++i) {
            leaves[i] = weighted
                ? Identity.computeWeightedLeaf(registeredList[i], ghostWeight[registeredList[i]])
                : registeredList[i];
        }
        bytes32 root = Merkle.computeRoot(leaves);
        // A third of elections open 6 hours in the future, so the
        // fuzz also exercises pre-open actions (notably
        // setElectionVerifier and setElectionVoterRoot, which the
        // contract only allows before the window opens).
        uint256 start = block.timestamp + (seed % 3 == 0 ? 6 hours : 0);
        uint256 end = start + 1 days;
        // Half the elections pin verifierB explicitly, so the fuzz
        // exercises per-election verifier pinning; the rest pin the
        // default (address(0) at creation).
        bool useB = seed % 2 == 0;
        IVerifier pinned = useB ? IVerifier(address(verifierB)) : IVerifier(address(0));
        uint256 electionId;
        if (weighted) {
            electionId = voting.createWeightedElection("Fuzz Election", choices, root, pinned, start, start, end);
        } else if (ranked) {
            electionId = voting.createRankedElection("Fuzz Election", choices, root, pinned, start, start, end);
        } else if (approval) {
            electionId = voting.createApprovalElection("Fuzz Election", choices, root, pinned, start, start, end);
        } else {
            electionId = voting.createElection("Fuzz Election", choices, root, pinned, start, start, end);
        }
        ghostIsApproval[electionId] = approval;
        ghostIsRanked[electionId] = ranked;
        ghostIsWeighted[electionId] = weighted;
        for (uint256 i = 0; i < registeredList.length; ++i) {
            electionVoters[electionId].push(registeredList[i]);
            electionLeaves[electionId].push(leaves[i]);
        }
        ghostChoiceCount[electionId] = choiceCount;
        electionVotingStart[electionId] = start;
        electionVotingEnd[electionId] = end;
        ghostCreatedEnd[electionId] = end;
        ghostUsesVerifierB[electionId] = useB;
        ghostElectionVerifier[electionId] = address(useB ? verifierB : verifier);
        ghostQuorum[electionId] = 0;
        ghostRegisteredVoterCount[electionId] = 0;
        ghostVoterRoot[electionId] = root;
        ghostBallotChainHead[electionId] = voting.computeBallotChainGenesis(electionId);
        unchecked {
            ++electionsCreated;
            ++actionsTaken;
        }
    }

    /// @notice Cast a ballot for a pooled identity in an election.
    /// @dev No-op unless the election exists, is open, is not finalized,
    ///   the identity was in the election's voter snapshot, the
    ///   nullifier is unspent there, the verifier is accepting, and
    ///   the contract is not paused. Single-choice elections only — approval, ranked and weighted
    ///   elections take `castApprovalVote` / `castRankedVote` /
    ///   `castWeightedVote` instead, so a ballot can never be counted
    ///   under the wrong rules.
    function castVote(uint256 electionSeed, uint256 identitySeed, uint256 choiceSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (ghostPaused) return;
        if (ghostIsApproval[electionId] || ghostIsRanked[electionId] || ghostIsWeighted[electionId]) return;
        if (block.timestamp < electionVotingStart[electionId] || block.timestamp > electionVotingEnd[electionId]) {
            return;
        }
        // The election's own pinned verifier decides the ballot.
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 choiceCount = ghostChoiceCount[electionId];
        uint256 choice = choiceSeed % choiceCount;
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!_inSnapshot(electionId, commitment)) return;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostSpent[electionId][nullifier]) return;
        // A lent-out vote cannot be cast directly until the delegation
        // is revoked (or redeemed, after which the nullifier is spent
        // and the check above already returns).
        if (ghostDelegation[electionId][nullifier] != bytes32(0) && !ghostDelegationRedeemed[electionId][nullifier]) {
            return;
        }
        voting.castVote(electionId, nullifier, choice, proofA, proofB, proofC);
        ghostTallies[electionId][choice] += 1;
        ghostTotalVotes[electionId] += 1;
        ghostBallotChainHead[electionId] =
            voting.computeBallotChainStep(ghostBallotChainHead[electionId], nullifier, choice);
        ghostSpent[electionId][nullifier] = true;
        ghostSpentCount[electionId] += 1;
        electionSpentList[electionId].push(nullifier);
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Lend one pooled identity's vote to another pooled identity.
    /// @dev No-op unless the election exists, is a single-choice election
    ///   that has not finalized or been cancelled, the contract is not
    ///   paused, the window has not closed, the verifier is accepting,
    ///   and the delegator is in the election's snapshot with an
    ///   unspent nullifier and no outstanding delegation. The delegate
    ///   must be in the snapshot too: the contract cannot check that
    ///   (it holds no Merkle proof for the delegate), so the fuzz only
    ///   ever delegates to a registered voter — a delegation to an
    ///   unregistered commitment can never be redeemed in production
    ///   and must be revoked instead (see the README's limitations).
    ///   Delegating to yourself is allowed here — only redeeming your
    ///   own delegation is rejected, by the contract, so the fuzz
    ///   exercises that guard through the unit tests instead.
    function delegateVote(uint256 electionSeed, uint256 identitySeed, uint256 delegateSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (ghostPaused) return;
        if (ghostIsApproval[electionId] || ghostIsRanked[electionId] || ghostIsWeighted[electionId]) return;
        if (block.timestamp > electionVotingEnd[electionId]) return;
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!_inSnapshot(electionId, commitment)) return;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostSpent[electionId][nullifier]) return;
        if (ghostDelegation[electionId][nullifier] != bytes32(0)) return;
        uint256 j = delegateSeed % IDENTITY_COUNT;
        bytes32 delegateCommitment = identityCommitment(j);
        if (!_inSnapshot(electionId, delegateCommitment)) return;
        voting.delegateVote(electionId, nullifier, delegateCommitment, proofA, proofB, proofC);
        ghostDelegation[electionId][nullifier] = delegateCommitment;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Take a lent-out vote back before the delegate redeems it.
    /// @dev No-op unless the election exists and has not finalized or
    ///   been cancelled, the verifier is accepting, and the identity
    ///   holds a live (unredeemed) delegation. Revoking needs no
    ///   window and ignores the pause — it casts nothing — so the
    ///   handler mirrors the contract and checks neither.
    function revokeDelegation(uint256 electionSeed, uint256 identitySeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostDelegation[electionId][nullifier] == bytes32(0)) return;
        if (ghostDelegationRedeemed[electionId][nullifier]) return;
        voting.revokeDelegation(electionId, nullifier, proofA, proofB, proofC);
        ghostDelegation[electionId][nullifier] = bytes32(0);
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Cast one ballot for a pooled identity plus every vote delegated to them.
    /// @dev Same guards as `castVote`, plus the delegate must carry at
    ///   least one live delegation. Up to three delegators are redeemed
    ///   per call (the contract caps at 32; three keeps the fuzz
    ///   moving while still exercising multi-vote redemption). The
    ///   ghost mirrors the on-chain order — the delegate's ballot
    ///   first, then each delegated ballot — so the tally, total,
    ///   spent-nullifier and ballot-chain invariants all stay exact.
    ///   A self-delegation (the delegate lent their own vote to
    ///   themselves) is skipped, not redeemed: the contract rejects
    ///   redeeming your own nullifier, so the fuzz leaves that
    ///   delegation standing for a later revoke.
    function castDelegatedVote(uint256 electionSeed, uint256 identitySeed, uint256 choiceSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (ghostPaused) return;
        if (ghostIsApproval[electionId] || ghostIsRanked[electionId] || ghostIsWeighted[electionId]) return;
        if (block.timestamp < electionVotingStart[electionId] || block.timestamp > electionVotingEnd[electionId]) {
            return;
        }
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!_inSnapshot(electionId, commitment)) return;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostSpent[electionId][nullifier]) return;
        bytes32[] memory delegators = new bytes32[](3);
        uint256 count;
        for (uint256 k = 0; k < IDENTITY_COUNT && count < 3; ++k) {
            bytes32 delegatorNullifier = identityNullifier(k, electionId);
            if (delegatorNullifier == nullifier) continue;
            if (ghostDelegation[electionId][delegatorNullifier] != commitment) continue;
            if (ghostDelegationRedeemed[electionId][delegatorNullifier]) continue;
            if (ghostSpent[electionId][delegatorNullifier]) continue;
            delegators[count] = delegatorNullifier;
            unchecked {
                ++count;
            }
        }
        if (count == 0) return;
        bytes32[] memory callList = new bytes32[](count);
        for (uint256 k = 0; k < count; ++k) {
            callList[k] = delegators[k];
        }
        uint256 choice = choiceSeed % ghostChoiceCount[electionId];
        voting.castDelegatedVote(electionId, nullifier, commitment, callList, choice, proofA, proofB, proofC);
        ghostBallotChainHead[electionId] =
            voting.computeBallotChainStep(ghostBallotChainHead[electionId], nullifier, choice);
        ghostTallies[electionId][choice] += 1;
        ghostTotalVotes[electionId] += 1;
        ghostSpent[electionId][nullifier] = true;
        ghostSpentCount[electionId] += 1;
        electionSpentList[electionId].push(nullifier);
        for (uint256 k = 0; k < count; ++k) {
            bytes32 delegatorNullifier = callList[k];
            ghostDelegationRedeemed[electionId][delegatorNullifier] = true;
            ghostBallotChainHead[electionId] =
                voting.computeBallotChainStep(ghostBallotChainHead[electionId], delegatorNullifier, choice);
            ghostTallies[electionId][choice] += 1;
            ghostTotalVotes[electionId] += 1;
            ghostSpent[electionId][delegatorNullifier] = true;
            ghostSpentCount[electionId] += 1;
            electionSpentList[electionId].push(delegatorNullifier);
        }
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Cast an approval ballot for a pooled identity in an election.
    /// @dev Same guards as `castVote`, plus the election must be an
    ///   approval election. The bitmask is derived from the seed: a
    ///   non-empty subset of the choices (1 .. 2**choiceCount - 1), so
    ///   the fuzz exercises single-approval, multi-approval and
    ///   approve-all ballots. Each set bit adds one approval to the
    ///   ghost tally of that choice; the ballot still counts once
    ///   toward the total.
    function castApprovalVote(uint256 electionSeed, uint256 identitySeed, uint256 approvalsSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (ghostPaused) return;
        if (!ghostIsApproval[electionId]) return;
        if (block.timestamp < electionVotingStart[electionId] || block.timestamp > electionVotingEnd[electionId]) {
            return;
        }
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 choiceCount = ghostChoiceCount[electionId];
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!_inSnapshot(electionId, commitment)) return;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostSpent[electionId][nullifier]) return;
        uint256 approvals = 1 + (approvalsSeed % ((1 << choiceCount) - 1));
        voting.castApprovalVote(electionId, nullifier, approvals, proofA, proofB, proofC);
        for (uint256 c = 0; c < choiceCount; ++c) {
            if ((approvals >> c) & 1 == 1) {
                ghostTallies[electionId][c] += 1;
            }
        }
        ghostTotalVotes[electionId] += 1;
        ghostBallotChainHead[electionId] =
            voting.computeBallotChainStep(ghostBallotChainHead[electionId], nullifier, approvals);
        ghostSpent[electionId][nullifier] = true;
        ghostSpentCount[electionId] += 1;
        electionSpentList[electionId].push(nullifier);
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Cast a ranked ballot for a pooled identity in an election.
    /// @dev Same guards as `castVote`, plus the election must be a
    ///   ranked election. The ranking is a deterministic shuffle of
    ///   the choices, seeded by the fuzz input (Fisher-Yates over a
    ///   keccak chain), so the fuzz exercises every ranking shape.
    ///   Each rank position adds its Borda points to the ghost tally
    ///   of that choice; the ballot still counts once toward the total.
    function castRankedVote(uint256 electionSeed, uint256 identitySeed, uint256 rankingSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (ghostPaused) return;
        if (!ghostIsRanked[electionId]) return;
        if (block.timestamp < electionVotingStart[electionId] || block.timestamp > electionVotingEnd[electionId]) {
            return;
        }
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 choiceCount = ghostChoiceCount[electionId];
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!_inSnapshot(electionId, commitment)) return;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostSpent[electionId][nullifier]) return;
        uint256[] memory ranking = new uint256[](choiceCount);
        for (uint256 c = 0; c < choiceCount; ++c) {
            ranking[c] = c;
        }
        uint256 s = rankingSeed;
        for (uint256 c = 0; c < choiceCount; ++c) {
            s = uint256(keccak256(abi.encode(s, c)));
            uint256 j = c + (s % (choiceCount - c));
            (ranking[c], ranking[j]) = (ranking[j], ranking[c]);
        }
        voting.castRankedVote(electionId, nullifier, ranking, proofA, proofB, proofC);
        uint256 packed;
        for (uint256 c = 0; c < choiceCount; ++c) {
            packed |= ranking[c] << (4 * c);
        }
        ghostBallotChainHead[electionId] =
            voting.computeBallotChainStep(ghostBallotChainHead[electionId], nullifier, packed);
        for (uint256 c = 0; c < choiceCount; ++c) {
            ghostTallies[electionId][ranking[c]] += choiceCount - 1 - c;
        }
        ghostTotalVotes[electionId] += 1;
        ghostSpent[electionId][nullifier] = true;
        ghostSpentCount[electionId] += 1;
        electionSpentList[electionId].push(nullifier);
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Cast a weighted ballot for a pooled identity in an election.
    /// @dev Same guards as `castVote`, plus the election must be a
    ///   weighted election. The weight is the identity's registered
    ///   weight (1-4 by pool index): the ballot counts at that weight,
    ///   so the ghost tally grows by the weight while the ballot still
    ///   counts once toward the total — and the ghost total weight
    ///   tracks the sum the tallies must match.
    function castWeightedVote(uint256 electionSeed, uint256 identitySeed, uint256 choiceSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (electionSeed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (ghostPaused) return;
        if (!ghostIsWeighted[electionId]) return;
        if (block.timestamp < electionVotingStart[electionId] || block.timestamp > electionVotingEnd[electionId]) {
            return;
        }
        bool accepting = ghostUsesVerifierB[electionId] ? verifierB.accept() : verifier.accept();
        if (!accepting) return;
        uint256 choiceCount = ghostChoiceCount[electionId];
        uint256 choice = choiceSeed % choiceCount;
        uint256 i = identitySeed % IDENTITY_COUNT;
        bytes32 commitment = identityCommitment(i);
        if (!_inSnapshot(electionId, commitment)) return;
        bytes32 nullifier = identityNullifier(i, electionId);
        if (ghostSpent[electionId][nullifier]) return;
        uint256 weight = ghostWeight[commitment];
        voting.castWeightedVote(electionId, nullifier, choice, weight, proofA, proofB, proofC);
        uint256 bound = uint256(keccak256(abi.encode(choice, weight))) % SCALAR_FIELD;
        ghostBallotChainHead[electionId] =
            voting.computeBallotChainStep(ghostBallotChainHead[electionId], nullifier, bound);
        ghostTallies[electionId][choice] += weight;
        ghostTotalVotes[electionId] += 1;
        ghostTotalWeight[electionId] += weight;
        ghostSpent[electionId][nullifier] = true;
        ghostSpentCount[electionId] += 1;
        electionSpentList[electionId].push(nullifier);
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Move time forward by 1-12 hours.
    function warpTime(uint256 seed) public {
        vm.warp(block.timestamp + 1 hours + (seed % 11 hours));
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Finalize an election whose window has ended (no-op otherwise).
    /// @dev Also a no-op while turnout is below the election's quorum,
    ///   and while the challenge window is still open: finalize
    ///   reverts then, and the fuzz must warp past the window (or
    ///   cancel) instead of finalizing.
    function finalizeElection(uint256 seed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp < electionVotingEnd[electionId]) return;
        if (block.timestamp < electionVotingEnd[electionId] + ghostChallengePeriod[electionId]) return;
        if (ghostTotalVotes[electionId] < ghostQuorum[electionId]) return;
        voting.finalize(electionId);
        ghostFinalized[electionId] = true;
        ghostFinalizedAt[electionId] = block.timestamp;
        uint256 choiceCount = ghostChoiceCount[electionId];
        for (uint256 c = 0; c < choiceCount; ++c) {
            ghostFinalTallies[electionId][c] = ghostTallies[electionId][c];
        }
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Anchor a finalized election's result on-chain (no-op
    ///   unless the election is finalized and not yet attested).
    /// @dev One-shot: the attestation hashes the finalized state,
    ///   which is immutable, so there is nothing to re-attest.
    function attestResults(uint256 seed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (!ghostFinalized[electionId]) return;
        if (ghostAttested[electionId]) return;
        voting.attestResults(electionId);
        ghostAttested[electionId] = true;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Cancel an election that is neither finalized nor already cancelled.
    function cancelElection(uint256 seed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        voting.cancelElection(electionId);
        ghostCancelled[electionId] = true;
        ghostCancelledTotalVotes[electionId] = ghostTotalVotes[electionId];
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Extend an open election's voting window by 1-12 hours.
    function extendVotingWindow(uint256 seed, uint256 hoursSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp >= electionVotingEnd[electionId]) return;
        uint256 newEnd = electionVotingEnd[electionId] + 1 hours + (hoursSeed % 11 hours);
        voting.extendVotingWindow(electionId, newEnd);
        electionVotingEnd[electionId] = newEnd;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Flip the mock verifier's accept switch.
    function toggleVerifier() public {
        verifier.setAccept(!verifier.accept());
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Flip verifierB's accept switch.
    function toggleVerifierB() public {
        verifierB.setAccept(!verifierB.accept());
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Flip the contract-wide pause flag.
    /// @dev The ghost flag follows every flip, and every cast action
    ///   no-ops while it is set — the same ballots the contract
    ///   would revert on. Pausing never touches finalized or
    ///   cancelled elections, and finalize / cancel / extend / attest
    ///   keep working while paused, so those actions need no guard.
    function togglePause() public {
        if (ghostPaused) {
            voting.unpause();
        } else {
            voting.pause();
        }
        ghostPaused = !ghostPaused;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Set one not-yet-open election's quorum (0-8 ballots).
    /// @dev No-op unless the election exists and voting has not
    ///   started yet — the contract freezes the quorum once ballots
    ///   can be cast. The ghost quorum follows every legal change.
    function setQuorum(uint256 seed, uint256 quorumSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp >= electionVotingStart[electionId]) return;
        uint256 quorum = quorumSeed % 9;
        voting.setQuorum(electionId, quorum);
        ghostQuorum[electionId] = quorum;
        // A clone's snapshot follows its own legal changes, so the
        // clone invariant keeps comparing against what the clone
        // should hold now — not what it was born with.
        if (cloneSourceOf[electionId] != 0) cloneQuorumSnapshot[electionId] = quorum;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Set one not-yet-open election's challenge period (0-2 days).
    /// @dev No-op unless the election exists and voting has not
    ///   started yet — the contract freezes the period once ballots
    ///   can be cast. The ghost period follows every legal change.
    function setChallengePeriod(uint256 seed, uint256 periodSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp >= electionVotingStart[electionId]) return;
        uint256 period = periodSeed % (2 days + 1);
        voting.setChallengePeriod(electionId, period);
        ghostChallengePeriod[electionId] = period;
        // A clone's snapshot follows its own legal changes, so the
        // clone invariant keeps comparing against what the clone
        // should hold now — not what it was born with.
        if (cloneSourceOf[electionId] != 0) cloneChallengeSnapshot[electionId] = period;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Declare one not-yet-open election's registered-voter
    ///   count (0-8 declared voters).
    /// @dev No-op unless the election exists and voting has not
    ///   started yet — the contract freezes the count once ballots
    ///   can be cast. The ghost count follows every legal change.
    ///   The range covers the 8-identity pool, so a campaign can
    ///   declare fewer voters than ballots cast and exercise the
    ///   over-100% turnout the contract reports honestly.
    function setRegisteredVoterCount(uint256 seed, uint256 countSeed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp >= electionVotingStart[electionId]) return;
        uint256 count = countSeed % 9;
        voting.setRegisteredVoterCount(electionId, count);
        ghostRegisteredVoterCount[electionId] = count;
        // A clone's snapshot follows its own legal changes, so the
        // clone invariant keeps comparing against what the clone
        // should hold now — not what it was born with.
        if (cloneSourceOf[electionId] != 0) cloneRegisteredCountSnapshot[electionId] = count;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Swap one not-yet-open election's pinned verifier.
    /// @dev No-op unless the election exists and voting has not
    ///   started yet — the contract freezes the pin once ballots
    ///   can be cast. The swap flips the election between the two
    ///   mock verifiers, and the ghost pin follows.
    function setElectionVerifier(uint256 seed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp >= electionVotingStart[electionId]) return;
        bool useB = !ghostUsesVerifierB[electionId];
        voting.setElectionVerifier(electionId, useB ? IVerifier(address(verifierB)) : IVerifier(address(verifier)));
        ghostUsesVerifierB[electionId] = useB;
        ghostElectionVerifier[electionId] = address(useB ? verifierB : verifier);
        if (cloneSourceOf[electionId] != 0) cloneVerifierSnapshot[electionId] = ghostElectionVerifier[electionId];
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Fix one not-yet-open election's voter root to include a
    ///   voter registered after the election was created.
    /// @dev No-op unless the election exists, voting has not started
    ///   yet, and some registered identity is missing from the
    ///   election's snapshot — elections snapshot every registered
    ///   voter at creation, so a missing voter must have registered
    ///   afterwards. The new leaf is appended (weighted leaf for
    ///   weighted elections), the root is recomputed from the ghost
    ///   leaves, and the ghost root follows the fix — the snapshot
    ///   invariant then re-verifies the new root from the leaves.
    function setElectionVoterRoot(uint256 seed) public {
        if (electionsCreated == 0) return;
        uint256 electionId = 1 + (seed % electionsCreated);
        if (ghostFinalized[electionId]) return;
        if (ghostCancelled[electionId]) return;
        if (block.timestamp >= electionVotingStart[electionId]) return;
        bytes32 missing = bytes32(0);
        for (uint256 i = 0; i < IDENTITY_COUNT; ++i) {
            bytes32 commitment = identityCommitment(i);
            if (!ghostRegistered[commitment]) continue;
            if (_inSnapshot(electionId, commitment)) continue;
            missing = commitment;
            break;
        }
        if (missing == bytes32(0)) return;
        bytes32 leaf =
            ghostIsWeighted[electionId] ? Identity.computeWeightedLeaf(missing, ghostWeight[missing]) : missing;
        electionVoters[electionId].push(missing);
        electionLeaves[electionId].push(leaf);
        bytes32 root = Merkle.computeRoot(electionLeaves[electionId]);
        voting.setElectionVoterRoot(electionId, root);
        ghostVoterRoot[electionId] = root;
        if (cloneSourceOf[electionId] != 0) cloneRootSnapshot[electionId] = root;
        unchecked {
            ++actionsTaken;
        }
    }

    /// @notice Clone one existing election into a fresh election.
    /// @dev No-op unless an election exists. The clone copies the
    ///   source's choices, voter root, pinned verifier, mode, quorum
    ///   and challenge period; the ghost seeds the clone's state from
    ///   the source
    ///   (voter snapshot and leaves, so the root invariant still
    ///   recomputes from the same leaves) and records the clone's
    ///   source for the clone invariant. The clone opens immediately
    ///   and starts empty — zero tallies, genesis chain head — so the
    ///   fuzz can cast ballots in it and verify the tallies stay
    ///   independent of the source's.
    function cloneElection(uint256 seed) public {
        if (electionsCreated == 0) return;
        uint256 sourceId = 1 + (seed % electionsCreated);
        uint256 start = block.timestamp;
        uint256 end = start + 1 days;
        uint256 cloneId = voting.cloneElection(sourceId, "Fuzz Clone", start, start, end);
        cloneSourceOf[cloneId] = sourceId;
        ghostIsApproval[cloneId] = ghostIsApproval[sourceId];
        ghostIsRanked[cloneId] = ghostIsRanked[sourceId];
        ghostIsWeighted[cloneId] = ghostIsWeighted[sourceId];
        for (uint256 i = 0; i < electionVoters[sourceId].length; ++i) {
            electionVoters[cloneId].push(electionVoters[sourceId][i]);
            electionLeaves[cloneId].push(electionLeaves[sourceId][i]);
        }
        ghostChoiceCount[cloneId] = ghostChoiceCount[sourceId];
        electionVotingStart[cloneId] = start;
        electionVotingEnd[cloneId] = end;
        ghostCreatedEnd[cloneId] = end;
        ghostUsesVerifierB[cloneId] = ghostUsesVerifierB[sourceId];
        ghostElectionVerifier[cloneId] = ghostElectionVerifier[sourceId];
        ghostQuorum[cloneId] = ghostQuorum[sourceId];
        ghostChallengePeriod[cloneId] = ghostChallengePeriod[sourceId];
        ghostRegisteredVoterCount[cloneId] = ghostRegisteredVoterCount[sourceId];
        ghostVoterRoot[cloneId] = ghostVoterRoot[sourceId];
        ghostBallotChainHead[cloneId] = voting.computeBallotChainGenesis(cloneId);
        // Snapshots of the source's config at clone time — the
        // invariant compares the clone against these, not the
        // source's live values, because either election may change
        // its own quorum/root/verifier afterwards.
        cloneQuorumSnapshot[cloneId] = ghostQuorum[sourceId];
        cloneChallengeSnapshot[cloneId] = ghostChallengePeriod[sourceId];
        cloneRegisteredCountSnapshot[cloneId] = ghostRegisteredVoterCount[sourceId];
        cloneRootSnapshot[cloneId] = ghostVoterRoot[sourceId];
        cloneVerifierSnapshot[cloneId] = ghostElectionVerifier[sourceId];
        unchecked {
            ++electionsCreated;
            ++actionsTaken;
        }
    }

    function _registeredMemory() internal view returns (bytes32[] memory out) {
        out = new bytes32[](registeredList.length);
        for (uint256 i = 0; i < registeredList.length; ++i) {
            out[i] = registeredList[i];
        }
    }

    function _indexOfGhost(bytes32 commitment) internal view returns (uint256) {
        for (uint256 i = 0; i < registeredList.length; ++i) {
            if (registeredList[i] == commitment) return i;
        }
        revert("ZkVotingHandler: ghost commitment missing");
    }

    function _inSnapshot(uint256 electionId, bytes32 commitment) internal view returns (bool) {
        bytes32[] storage voters = electionVoters[electionId];
        for (uint256 i = 0; i < voters.length; ++i) {
            if (voters[i] == commitment) return true;
        }
        return false;
    }
}
