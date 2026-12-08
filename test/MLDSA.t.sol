// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {Shake} from "../src/mldsa/Shake.sol";
import {MLDSA} from "../src/mldsa/MLDSA.sol";

contract Harness {
    function s128(bytes memory m, uint256 n) external pure returns (bytes memory) {
        return Shake.shake128(m, n);
    }

    function s256(bytes memory m, uint256 n) external pure returns (bytes memory) {
        return Shake.shake256(m, n);
    }

    function verify(bytes memory pk, bytes memory m, bytes memory ctx, bytes memory sig) external pure returns (bool) {
        return MLDSA.verify(pk, m, ctx, sig);
    }
}

// Vectors come from noble post-quantum (tools/gen-vectors.mjs), an independent implementation.
contract MLDSATest is Test {
    Harness h;

    function setUp() public {
        h = new Harness();
    }

    function _bytes(string memory json, string memory path) internal pure returns (bytes memory) {
        return vm.parseJsonBytes(json, path);
    }

    function test_shake_matches_fips202() public view {
        string memory j = vm.readFile("test/vectors/shake.json");
        for (uint256 i; i < 5; ++i) {
            string memory b = string.concat(".v[", vm.toString(i), "]");
            bytes memory input = _bytes(j, string.concat(b, ".input"));
            assertEq(h.s128(input, 400), _bytes(j, string.concat(b, ".s128")), "shake128");
            assertEq(h.s256(input, 300), _bytes(j, string.concat(b, ".s256")), "shake256");
        }
    }

    function _check(string memory file) internal {
        string memory j = vm.readFile(file);
        for (uint256 i; i < 3; ++i) {
            string memory b = string.concat(".v[", vm.toString(i), "]");
            bytes memory pk = _bytes(j, string.concat(b, ".pk"));
            bytes memory m = _bytes(j, string.concat(b, ".msg"));
            bytes memory ctx = _bytes(j, string.concat(b, ".ctx"));
            bytes memory sig = _bytes(j, string.concat(b, ".sig"));

            uint256 g = gasleft();
            bool ok = h.verify(pk, m, ctx, sig);
            console.log(file, i, "gas", g - gasleft());
            assertTrue(ok, "valid signature rejected");

            // forged: flip one bit in c~, in z, in the hint area; wrong message; wrong context
            bytes memory s2 = bytes.concat(sig);
            s2[0] ^= 0x01;
            assertFalse(h.verify(pk, m, ctx, s2), "flipped c~ accepted");
            s2 = bytes.concat(sig);
            s2[100] ^= 0x10;
            assertFalse(h.verify(pk, m, ctx, s2), "flipped z accepted");
            s2 = bytes.concat(sig);
            s2[s2.length - 1] ^= 0x01;
            assertFalse(h.verify(pk, m, ctx, s2), "flipped hint accepted");
            bytes memory m2 = bytes.concat(m, hex"00");
            assertFalse(h.verify(pk, m2, ctx, sig), "other message accepted");
            assertFalse(h.verify(pk, m, bytes.concat(ctx, "x"), sig), "other context accepted");
            bytes memory pk2 = bytes.concat(pk);
            pk2[40] ^= 0x04;
            assertFalse(h.verify(pk2, m, ctx, sig), "other key accepted");
        }
    }

    function test_mldsa44_noble_vectors() public {
        _check("test/vectors/mldsa44.json");
    }

    function test_mldsa65_noble_vectors() public {
        _check("test/vectors/mldsa65.json");
    }

    function test_malformed_lengths_return_false() public view {
        assertFalse(h.verify(new bytes(1311), "m", "", new bytes(2420)));
        assertFalse(h.verify(new bytes(1312), "m", "", new bytes(2419)));
        assertFalse(h.verify(new bytes(1312), "m", new bytes(256), new bytes(2420)));
    }
}
