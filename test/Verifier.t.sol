// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Test} from "forge-std/Test.sol";
import {Groth16Verifier} from "../src/Groth16Verifier.sol";
import {MockVerifier} from "../src/MockVerifier.sol";
import {Ownable} from "../src/Ownable.sol";

/// @notice Tests for the proof verifiers.
/// @dev There is no real circuit yet, so no *valid* Groth16 proof exists
///   for the placeholder key: the Groth16 tests assert the honest
///   behaviour for that situation — malformed proofs return false, wrong
///   input counts revert — while the voting flow itself is exercised
///   through MockVerifier.
contract VerifierTest is Test {
    Groth16Verifier internal groth16;
    MockVerifier internal mock;

    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function setUp() public {
        groth16 = new Groth16Verifier(_placeholderVk());
        mock = new MockVerifier();
    }

    /// @notice A placeholder verifying key built from the curve generators.
    /// @dev alpha = G1 generator, beta/gamma/delta = G2 generator, IC =
    ///   [G1, 2*G1, 3*G1, 4*G1, 5*G1] (5 points => 4 public inputs:
    ///   [voterRoot, nullifier, electionId, choice]). G2 generator
    ///   coordinates verified against py_ecc and the pairing precompile.
    function _placeholderVk() internal pure returns (Groth16Verifier.VerifyingKey memory vk) {
        vk.alpha1 = Groth16Verifier.G1Point(1, 2);
        vk.beta2 = Groth16Verifier.G2Point(
            [
                10857046999023057135944570762232829481370756359578518086990519993285655852781,
                11559732032986387107991004021392285783925812861821192530917403151452391805634
            ],
            [
                8495653923123431417604973247489272438418190587263600148770280649306958101930,
                4082367875863433681332203403145435568316851327593401208105741076214120093531
            ]
        );
        vk.gamma2 = vk.beta2;
        vk.delta2 = vk.beta2;
        vk.ic = new Groth16Verifier.G1Point[](5);
        vk.ic[0] = Groth16Verifier.G1Point(1, 2);
        vk.ic[1] = Groth16Verifier.G1Point(
            1368015179489954701390400359078579693043519447331113978918064868415326638035,
            9918110051302171585080402603319702774565515993150576347155970296011118125764
        );
        vk.ic[2] = Groth16Verifier.G1Point(
            3353031288059533942658390886683067124040920775575537747144343083137631628272,
            19321533766552368860946552437480515441416830039777911637913418824951667761761
        );
        vk.ic[3] = Groth16Verifier.G1Point(
            3010198690406615200373504922352659861758983907867017329644089018310584441462,
            4027184618003122424972590350825261965929648733675738730716654005365300998076
        );
        vk.ic[4] = Groth16Verifier.G1Point(
            10744596414106452074759370245733544594153395043370666422502510773307029471145,
            848677436511517736191562425154572367705380862894644942948681172815252343932
        );
    }

    function _inputs() internal pure returns (uint256[] memory) {
        uint256[] memory input = new uint256[](4);
        input[0] = 123;
        input[1] = 456;
        input[2] = 1;
        input[3] = 0;
        return input;
    }

    function test_groth16ExpectsFourPublicInputs() public view {
        assertEq(groth16.publicInputsCount(), 4);
    }

    function test_groth16RejectsGarbageProof() public view {
        // Generator points as a "proof": well-formed, on-curve, but not a
        // valid proof for the placeholder key — must return false, not revert.
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [
            [
                10857046999023057135944570762232829481370756359578518086990519993285655852781,
                11559732032986387107991004021392285783925812861821192530917403151452391805634
            ],
            [
                8495653923123431417604973247489272438418190587263600148770280649306958101930,
                4082367875863433681332203403145435568316851327593401208105741076214120093531
            ]
        ];
        uint256[2] memory c = [uint256(1), uint256(2)];
        assertFalse(groth16.verifyProof(a, b, c, _inputs()));
    }

    function test_groth16RejectsOffCurveProof() public view {
        // Points that are not on the curve: the pairing precompile refuses
        // them, and the verifier must answer false rather than revert.
        uint256[2] memory a = [uint256(3), uint256(4)];
        uint256[2][2] memory b = [[uint256(5), uint256(6)], [uint256(7), uint256(8)]];
        uint256[2] memory c = [uint256(9), uint256(10)];
        assertFalse(groth16.verifyProof(a, b, c, _inputs()));
    }

    function test_groth16RevertsOnWrongInputCount() public {
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [[uint256(1), uint256(2)], [uint256(1), uint256(2)]];
        uint256[2] memory c = [uint256(1), uint256(2)];
        uint256[] memory short = new uint256[](2);
        vm.expectRevert(abi.encodeWithSelector(Groth16Verifier.InvalidPublicInputLength.selector, 4, 2));
        groth16.verifyProof(a, b, c, short);
    }

    function test_groth16RevertsOnOversizedPublicInput() public {
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [[uint256(1), uint256(2)], [uint256(1), uint256(2)]];
        uint256[2] memory c = [uint256(1), uint256(2)];
        uint256[] memory input = _inputs();
        input[0] = SCALAR_FIELD;
        vm.expectRevert(abi.encodeWithSelector(Groth16Verifier.InvalidPublicInput.selector, 0, SCALAR_FIELD));
        groth16.verifyProof(a, b, c, input);
    }

    function test_mockAcceptsByDefault() public {
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [[uint256(1), uint256(2)], [uint256(1), uint256(2)]];
        uint256[2] memory c = [uint256(1), uint256(2)];
        assertTrue(mock.verifyProof(a, b, c, _inputs()));
    }

    function test_mockRejectsWhenSwitchedOff() public {
        mock.setAccept(false);
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [[uint256(1), uint256(2)], [uint256(1), uint256(2)]];
        uint256[2] memory c = [uint256(1), uint256(2)];
        assertFalse(mock.verifyProof(a, b, c, _inputs()));
    }

    function test_mockRecordsThePublicInputs() public {
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [[uint256(1), uint256(2)], [uint256(1), uint256(2)]];
        uint256[2] memory c = [uint256(1), uint256(2)];
        uint256[] memory input = _inputs();
        input[1] = 0xB001;
        input[2] = 7;
        input[3] = 2;
        assertTrue(mock.verifyProof(a, b, c, input));
        assertEq(mock.lastNullifier(), bytes32(uint256(0xB001)));
        assertEq(mock.lastElectionId(), 7);
        assertEq(mock.lastChoice(), 2);
        assertEq(mock.calls(), 1);
    }

    function test_mockRejectsNonOwnerSwitch() public {
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.NotOwner.selector, stranger));
        mock.setAccept(false);
    }
}
