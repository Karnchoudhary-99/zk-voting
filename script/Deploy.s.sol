// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Script, console} from "forge-std/Script.sol";
import {Groth16Verifier} from "../src/Groth16Verifier.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {NullifierRegistry} from "../src/NullifierRegistry.sol";
import {VoterRegistry} from "../src/VoterRegistry.sol";
import {ZkVoting} from "../src/ZkVoting.sol";

/// @title Deploy — deploy the full ZK voting stack
/// @notice Deploys VoterRegistry, NullifierRegistry, Groth16Verifier and
///   ZkVoting, then transfers NullifierRegistry ownership to ZkVoting so
///   only the voting contract can spend nullifiers.
///
///   The Groth16 verifier is deployed with a *placeholder* verifying key
///   built from the curve generators (alpha = G1 generator, beta/gamma/
///   delta = G2 generator, IC = G1..5*G1). No valid proof exists for
///   that key, so it rejects every proof until the authority replaces it
///   with the key from the real circuit's trusted setup via
///   `ZkVoting.setVerifier`. The G2 generator coordinates were verified
///   against py_ecc and the pairing precompile (see test/Verifier.t.sol).
///
///   Usage:
///     forge script script/Deploy.s.sol --rpc-url <url> --broadcast
contract Deploy is Script {
    function run() external {
        vm.startBroadcast();

        VoterRegistry voterRegistry = new VoterRegistry();
        NullifierRegistry nullifierRegistry = new NullifierRegistry();
        Groth16Verifier verifier = new Groth16Verifier(_placeholderVk());
        ZkVoting voting = new ZkVoting(IVerifier(address(verifier)), nullifierRegistry);
        nullifierRegistry.transferOwnership(address(voting));

        vm.stopBroadcast();

        console.log("VoterRegistry:     ", address(voterRegistry));
        console.log("NullifierRegistry: ", address(nullifierRegistry));
        console.log("Groth16Verifier:   ", address(verifier));
        console.log("ZkVoting:          ", address(voting));
        console.log("Owner (voting):    ", voting.owner());
        console.log("Nullifier owner:   ", nullifierRegistry.owner());
    }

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
}
