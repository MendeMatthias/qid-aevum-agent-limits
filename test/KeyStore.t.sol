// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {MLDSAKeyStore} from "../src/MLDSAKeyStore.sol";
import {MLDSAPrecompileShim} from "../src/MLDSAPrecompileShim.sol";

contract KeyStoreTest is Test {
    MLDSAKeyStore ks;

    function setUp() public {
        ks = new MLDSAKeyStore();
    }

    function _run(string memory file, uint256 rows) internal {
        string memory j = vm.readFile(file);
        for (uint256 i; i < 3; ++i) {
            string memory b = string.concat(".v[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(j, string.concat(b, ".pk"));
            bytes memory m = vm.parseJsonBytes(j, string.concat(b, ".msg"));
            bytes memory ctx = vm.parseJsonBytes(j, string.concat(b, ".ctx"));
            bytes memory sig = vm.parseJsonBytes(j, string.concat(b, ".sig"));

            uint256 g = gasleft();
            bytes32 id = ks.registerKey(pk);
            if (i == 0) console.log(file, "registerKey gas", g - gasleft());
            vm.expectRevert(MLDSAKeyStore.KeyNotExpanded.selector);
            ks.verify(id, m, ctx, sig);
            for (uint256 r; r < rows; ++r) {
                g = gasleft();
                ks.expandRow(id, r);
                if (i == 0) console.log("  expandRow gas", r, g - gasleft());
            }
            (,,, bool ready,) = ks.keyInfo(id);
            assertTrue(ready);

            g = gasleft();
            assertTrue(ks.verify(id, m, ctx, sig), "valid rejected");
            if (i == 0) console.log("  verify gas", g - gasleft());

            bytes memory s2 = bytes.concat(sig);
            s2[0] ^= 0x01;
            assertFalse(ks.verify(id, m, ctx, s2), "forged c~ accepted");
            s2 = bytes.concat(sig);
            s2[333] ^= 0x40;
            assertFalse(ks.verify(id, m, ctx, s2), "forged z accepted");
            assertFalse(ks.verify(id, bytes.concat(m, "!"), ctx, sig), "other message accepted");
        }
    }

    function test_keystore_mldsa44() public {
        _run("test/vectors/mldsa44.json", 4);
    }

    function test_keystore_mldsa65() public {
        _run("test/vectors/mldsa65.json", 6);
    }

    function test_rejects_unknown_and_bad_rows() public {
        vm.expectRevert(MLDSAKeyStore.UnsupportedKey.selector);
        ks.registerKey(new bytes(100));
        vm.expectRevert(MLDSAKeyStore.UnknownKey.selector);
        ks.expandRow(bytes32(uint256(1)), 0);
        string memory j = vm.readFile("test/vectors/mldsa44.json");
        bytes32 id = ks.registerKey(vm.parseJsonBytes(j, ".v[0].pk"));
        vm.expectRevert(MLDSAKeyStore.BadRow.selector);
        ks.expandRow(id, 4);
    }

    function test_precompile_shim_format() public {
        MLDSAPrecompileShim shim = new MLDSAPrecompileShim();
        string memory j = vm.readFile("test/vectors/mldsa44.json");
        // vector 1 uses the empty context, like the planned precompile
        bytes memory pk = vm.parseJsonBytes(j, ".v[1].pk");
        bytes memory m = vm.parseJsonBytes(j, ".v[1].msg");
        bytes memory sig = vm.parseJsonBytes(j, ".v[1].sig");
        (bool ok, bytes memory out) = address(shim).staticcall(abi.encode(pk, m, sig));
        assertTrue(ok);
        assertTrue(abi.decode(out, (bool)));
        sig[5] ^= 0x01;
        (ok, out) = address(shim).staticcall(abi.encode(pk, m, sig));
        assertTrue(ok);
        assertFalse(abi.decode(out, (bool)));
    }
}
