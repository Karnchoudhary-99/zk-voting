// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Identity} from "../src/Identity.sol";
import {Merkle} from "../src/Merkle.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @notice Election discovery: `getElectionIds` paginates the dense
///   id range `1 .. electionCount()` so dashboards and operator
///   scripts can list elections without guessing ids.
contract ElectionDiscoveryTest is Test {
    MockVerifier internal verifier;
    NullifierRegistry internal nullifiers;
    ZkVoting internal voting;

    bytes32 internal voterRoot;

    function setUp() public {
        verifier = new MockVerifier();
        nullifiers = new NullifierRegistry();
        voting = new ZkVoting(verifier, nullifiers);
        nullifiers.transferOwnership(address(voting));

        bytes32[] memory commitments = new bytes32[](3);
        commitments[0] = Identity.computeCommitment(0xA11CE, 0xB001);
        commitments[1] = Identity.computeCommitment(0xB0B5, 0xB002);
        commitments[2] = Identity.computeCommitment(0xCAFE, 0xB003);
        voterRoot = Merkle.computeRoot(commitments);
    }

    function _choices() internal pure returns (string[] memory choices) {
        choices = new string[](2);
        choices[0] = "Red";
        choices[1] = "Blue";
    }

    function _createElection(string memory title) internal returns (uint256) {
        return voting.createElection(
            title,
            _choices(),
            voterRoot,
            IVerifier(address(0)),
            block.timestamp,
            block.timestamp,
            block.timestamp + 1 days
        );
    }

    function _createFive() internal returns (uint256[] memory ids) {
        ids = new uint256[](5);
        ids[0] = _createElection("One");
        ids[1] = _createElection("Two");
        ids[2] = _createElection("Three");
        ids[3] = _createElection("Four");
        // A clone is a fifth election with its own id — ids stay dense
        // across creation paths, not just `createElection`.
        ids[4] = voting.cloneElection(ids[0], "One, again", block.timestamp, block.timestamp, block.timestamp + 1 days);
    }

    function test_emptyContractListsNothing() public view {
        assertEq(voting.electionCount(), 0);
        assertEq(voting.getElectionIds(0, 10).length, 0);
        assertEq(voting.getElectionIds(5, 10).length, 0);
        assertEq(voting.getElectionIds(0, 0).length, 0);
    }

    function test_fullListInCreationOrder() public {
        uint256[] memory created = _createFive();
        uint256[] memory listed = voting.getElectionIds(0, 5);
        assertEq(listed, created);
        assertEq(listed[0], 1);
        assertEq(listed[4], 5);
    }

    function test_paginationSlicesTheRange() public {
        _createFive();
        uint256[] memory page1 = voting.getElectionIds(0, 2);
        assertEq(page1.length, 2);
        assertEq(page1[0], 1);
        assertEq(page1[1], 2);

        uint256[] memory page2 = voting.getElectionIds(2, 2);
        assertEq(page2.length, 2);
        assertEq(page2[0], 3);
        assertEq(page2[1], 4);
    }

    function test_limitClampsAtTheEnd() public {
        _createFive();
        uint256[] memory last = voting.getElectionIds(4, 10);
        assertEq(last.length, 1);
        assertEq(last[0], 5);

        uint256[] memory all = voting.getElectionIds(0, 100);
        assertEq(all.length, 5);
        assertEq(all[4], 5);
    }

    function test_offsetPastTheEndIsEmpty() public {
        _createFive();
        assertEq(voting.getElectionIds(5, 10).length, 0);
        assertEq(voting.getElectionIds(99, 10).length, 0);
    }

    function test_zeroLimitIsEmpty() public {
        _createFive();
        assertEq(voting.getElectionIds(0, 0).length, 0);
        assertEq(voting.getElectionIds(3, 0).length, 0);
    }

    function test_listedIdsResolveToTheRightElections() public {
        _createFive();
        uint256[] memory listed = voting.getElectionIds(0, 5);
        (string memory title,,,,,,,,,) = voting.getElection(listed[2]);
        assertEq(title, "Three");
        (string memory cloneTitle,,,,,,,,,) = voting.getElection(listed[4]);
        assertEq(cloneTitle, "One, again");
    }
}
