// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";
import {ResultsJson} from "../script/ResultsJson.sol";

/// @title ExportResultsTest — the export the auditor reads is the export the chain holds
/// @notice Runs a full election with the seed-42 fixture voter set
///   (`tools/fixtures/voter-set.json`, 5 voters), casts three ballots
///   (choices 0, 1, 0), finalizes, attests the result on-chain, and
///   writes the two files the auditor consumes:
///     exports/election-1-results.json — on-chain results (via ResultsJson)
///     exports/election-1-ballots.json — the three ballots (nullifier + choice)
///   Then it parses both files back and asserts the values, so a drift
///   between the export builder and the contract goes red here instead
///   of in front of an auditor. CI audits the written files with
///   `tools/voter_tool.py audit-results` (see .github/workflows/ci.yml).
contract ExportResultsTest is Test {
    string internal constant VOTERS = "tools/fixtures/voter-set.json";

    // The root `voter_tool.py root` prints for the seed-42 fixture.
    bytes32 internal constant EXPECTED_ROOT = 0xb475aee5e49a5c022b66b25eb3928df14f71fbe5f3db23fe6d835f7dfcc0816c;

    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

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

    function _key(string memory base, uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(base, "[", vm.toString(i), "].", field);
    }

    function _fixtureVoters() internal view returns (uint256[] memory secrets, uint256[] memory nullifierSecrets) {
        string memory json = vm.readFile(VOTERS);
        uint256 count = vm.parseJsonUint(json, ".count");
        secrets = new uint256[](count);
        nullifierSecrets = new uint256[](count);
        for (uint256 i = 0; i < count; ++i) {
            secrets[i] = vm.parseJsonUint(json, _key(".voters", i, "secret"));
            nullifierSecrets[i] = vm.parseJsonUint(json, _key(".voters", i, "nullifier_secret"));
        }
    }

    function test_exportMatchesOnChainResults() public {
        (uint256[] memory secrets, uint256[] memory nullifierSecrets) = _fixtureVoters();

        verifier = new MockVerifier();
        nullifiers = new NullifierRegistry();
        voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));
        VoterRegistry registry = new VoterRegistry();

        bytes32[] memory commitments = new bytes32[](secrets.length);
        for (uint256 i = 0; i < secrets.length; ++i) {
            commitments[i] = Identity.computeCommitment(secrets[i], nullifierSecrets[i]);
        }
        registry.registerBatch(commitments);
        bytes32 voterRoot = Merkle.computeRoot(commitments);
        assertEq(voterRoot, EXPECTED_ROOT);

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

        // Declare the 5-voter fixture set before the window opens, so
        // the export carries a real registered-voter count for the
        // auditor's twelfth check (5 declared, 5 in the voter set).
        voting.setRegisteredVoterCount(electionId, secrets.length);
        assertEq(voting.registeredVoterCountOf(electionId), 5);

        vm.warp(block.timestamp + 1 hours);
        // Three ballots: voters 0 and 2 for Red Rover, voter 1 for Blue Rover.
        uint256[] memory ballotChoices = new uint256[](3);
        ballotChoices[0] = 0;
        ballotChoices[1] = 1;
        ballotChoices[2] = 0;
        bytes32[] memory ballotNullifiers = new bytes32[](3);
        for (uint256 i = 0; i < 3; ++i) {
            ballotNullifiers[i] = Identity.computeNullifier(nullifierSecrets[i], electionId);
            voting.castVote(electionId, ballotNullifiers[i], ballotChoices[i], proofA, proofB, proofC);
        }

        vm.warp(block.timestamp + 1 hours + 1);
        voting.finalize(electionId);

        // Anchor the result on-chain before exporting, so the export
        // carries a real attestation for the auditor to check.
        voting.attestResults(electionId);

        vm.createDir("exports", true);
        string memory resultsJson = ResultsJson.electionResultsJson(voting, electionId);
        vm.writeFile("exports/election-1-results.json", resultsJson);
        string memory ballotsJson = ResultsJson.ballotsJson(ballotNullifiers, ballotChoices);
        vm.writeFile("exports/election-1-ballots.json", ballotsJson);

        // Parse both files back: the export must say what the chain says.
        string memory readBack = vm.readFile("exports/election-1-results.json");
        assertEq(vm.parseJsonUint(readBack, ".election_id"), 1);
        assertEq(vm.parseJsonString(readBack, ".title"), "Best Mars Rover");
        assertEq(vm.parseJsonBytes32(readBack, ".voter_root"), EXPECTED_ROOT);
        assertEq(vm.parseJsonUint(readBack, ".tallies[0]"), 2);
        assertEq(vm.parseJsonUint(readBack, ".tallies[1]"), 1);
        assertEq(vm.parseJsonUint(readBack, ".total_votes"), 3);
        assertEq(vm.parseJsonUint(readBack, ".winning_choice"), 0);
        assertEq(vm.parseJsonUint(readBack, ".quorum"), 0);
        assertEq(vm.parseJsonUint(readBack, ".registered_voters"), 5);
        assertTrue(vm.parseJsonBool(readBack, ".finalized"));
        assertFalse(vm.parseJsonBool(readBack, ".cancelled"));
        assertEq(vm.parseJsonUint(readBack, ".mode"), 0);
        assertEq(vm.parseJsonBytes32(readBack, ".attestation"), voting.attestationOf(electionId));
        assertTrue(voting.attestationOf(electionId) != bytes32(0));
        assertEq(vm.parseJsonBytes32(readBack, ".ballot_chain_head"), voting.ballotChainHeadOf(electionId));
        assertTrue(voting.ballotChainHeadOf(electionId) != bytes32(0));

        string memory ballotsBack = vm.readFile("exports/election-1-ballots.json");
        assertEq(vm.parseJsonUint(ballotsBack, ".ballots[0].choice"), 0);
        assertEq(vm.parseJsonUint(ballotsBack, ".ballots[1].choice"), 1);
        assertEq(vm.parseJsonUint(ballotsBack, ".ballots[2].choice"), 0);
        assertEq(vm.parseJsonBytes32(ballotsBack, ".ballots[0].nullifier"), ballotNullifiers[0]);
        assertEq(vm.parseJsonBytes32(ballotsBack, ".ballots[2].nullifier"), ballotNullifiers[2]);
        console.log("export written: tallies [2, 1], total 3, winner 0");
    }
}
