// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IVerifier} from "./IVerifier.sol";

/// @title Groth16Verifier — Groth16 proof verification over alt_bn128
/// @notice Implements the standard Groth16 verification equation using the
///   bn128 precompiles (addition 0x06, scalar multiplication 0x07,
///   pairing check 0x08). Given a proof (A, B, C) and public inputs,
///   it checks:
///
///     e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
///
///   where vk_x = IC[0] + sum(input[i] * IC[i+1]) is the linear
///   combination of the verifying key's IC points with the public inputs.
///
///   The verifying key comes from the circuit's trusted setup and is
///   fixed at deployment. There is no real circuit yet, so the key
///   deployed by `script/Deploy.s.sol` is a *placeholder* built from the
///   curve generators: no valid proof exists for it, so it rejects every
///   proof until it is replaced with the key from a real trusted setup.
///   The verification *algorithm* here is the real one — the same code
///   verifies real proofs once a real key is supplied.
///
///   Points are stored with Fq2 coordinates in (real, imaginary) order,
///   matching py_ecc's `FQ2.coeffs`; the pairing precompile expects
///   (imaginary, real), so the order is swapped when encoding the call
///   (verified against the precompile with the known G2 generator).
contract Groth16Verifier is IVerifier {
    /// @notice A point on G1 (alt_bn128).
    struct G1Point {
        uint256 x;
        uint256 y;
    }

    /// @notice A point on G2 (alt_bn128 twist curve).
    /// @dev `x[0]` / `y[0]` are the real parts, `x[1]` / `y[1]` the
    ///   imaginary parts (py_ecc `FQ2.coeffs` order).
    struct G2Point {
        uint256[2] x;
        uint256[2] y;
    }

    /// @notice A Groth16 verifying key from a trusted setup.
    struct VerifyingKey {
        G1Point alpha1;
        G2Point beta2;
        G2Point gamma2;
        G2Point delta2;
        G1Point[] ic;
    }

    /// @notice Base field modulus of alt_bn128.
    uint256 internal constant FIELD_MODULUS =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @notice Scalar field order of alt_bn128 (public inputs must be < this).
    uint256 internal constant SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    VerifyingKey internal _vk;
    /// @notice The verifying key's IC points, stored separately: Solidity
    ///   cannot copy a struct containing a dynamic array of structs to
    ///   storage in one assignment, so the array lives on its own slot.
    G1Point[] internal _ic;

    error InvalidPublicInputLength(uint256 expected, uint256 actual);
    error InvalidPublicInput(uint256 index, uint256 value);

    constructor(VerifyingKey memory vk) {
        _vk.alpha1 = vk.alpha1;
        _vk.beta2 = vk.beta2;
        _vk.gamma2 = vk.gamma2;
        _vk.delta2 = vk.delta2;
        uint256 count = vk.ic.length;
        for (uint256 i = 0; i < count; ++i) {
            _ic.push(vk.ic[i]);
        }
    }

    /// @notice Number of public inputs this verifying key expects.
    function publicInputsCount() external view returns (uint256) {
        return _ic.length - 1;
    }

    /// @inheritdoc IVerifier
    function verifyProof(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256[] calldata input)
        external
        view
        returns (bool valid)
    {
        uint256 icLength = _ic.length;
        if (input.length != icLength - 1) {
            revert InvalidPublicInputLength(icLength - 1, input.length);
        }
        for (uint256 i = 0; i < input.length; ++i) {
            if (input[i] >= SCALAR_FIELD) revert InvalidPublicInput(i, input[i]);
        }

        // vk_x = IC[0] + sum(input[i] * IC[i+1]).
        G1Point memory vkX = _ic[0];
        for (uint256 i = 0; i < input.length; ++i) {
            (bool okMul, G1Point memory term) = _scalarMul(_ic[i + 1], input[i]);
            if (!okMul) return false;
            (bool okAdd, G1Point memory sum) = _add(vkX, term);
            if (!okAdd) return false;
            vkX = sum;
        }

        // Pairing check: e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
        G1Point memory negA = G1Point(a[0], FIELD_MODULUS - (a[1] % FIELD_MODULUS));
        G1Point[4] memory g1s;
        G2Point[4] memory g2s;
        g1s[0] = negA;
        g2s[0] = G2Point(b[0], b[1]);
        g1s[1] = _vk.alpha1;
        g2s[1] = _vk.beta2;
        g1s[2] = vkX;
        g2s[2] = _vk.gamma2;
        g1s[3] = G1Point(c[0], c[1]);
        g2s[3] = _vk.delta2;
        return _pairing(g1s, g2s);
    }

    /// @notice G1 addition via precompile 0x06.
    function _add(G1Point memory p, G1Point memory q) internal view returns (bool success, G1Point memory r) {
        (bool ok, bytes memory out) = address(0x06).staticcall(abi.encodePacked(p.x, p.y, q.x, q.y));
        success = ok && out.length == 64;
        if (success) {
            (r.x, r.y) = abi.decode(out, (uint256, uint256));
        }
    }

    /// @notice G1 scalar multiplication via precompile 0x07.
    function _scalarMul(G1Point memory p, uint256 scalar)
        internal
        view
        returns (bool success, G1Point memory r)
    {
        (bool ok, bytes memory out) = address(0x07).staticcall(abi.encodePacked(p.x, p.y, scalar));
        success = ok && out.length == 64;
        if (success) {
            (r.x, r.y) = abi.decode(out, (uint256, uint256));
        }
    }

    /// @notice Four-pair pairing check via precompile 0x08.
    /// @dev Returns false when the precompile rejects the input (e.g. a
    ///   proof point off the curve) instead of reverting, so a malformed
    ///   proof is simply an invalid proof.
    function _pairing(G1Point[4] memory g1, G2Point[4] memory g2) internal view returns (bool) {
        bytes memory input = abi.encodePacked(
            g1[0].x,
            g1[0].y,
            g2[0].x[1],
            g2[0].x[0],
            g2[0].y[1],
            g2[0].y[0],
            g1[1].x,
            g1[1].y,
            g2[1].x[1],
            g2[1].x[0],
            g2[1].y[1],
            g2[1].y[0],
            g1[2].x,
            g1[2].y,
            g2[2].x[1],
            g2[2].x[0],
            g2[2].y[1],
            g2[2].y[0],
            g1[3].x,
            g1[3].y,
            g2[3].x[1],
            g2[3].x[0],
            g2[3].y[1],
            g2[3].y[0]
        );
        (bool success, bytes memory out) = address(0x08).staticcall(input);
        return success && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }
}
