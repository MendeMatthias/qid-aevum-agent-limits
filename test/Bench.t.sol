// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;
import {Test, console} from "forge-std/Test.sol";
import {Shake} from "../src/mldsa/Shake.sol";
import {KeccakF1600} from "../src/mldsa/KeccakF1600.sol";

contract GasProbe is Test {
    function test_gas_parts() public view {
        uint256 g = gasleft();
        uint256 sp = Shake.init(168);
        console.log("init", g - gasleft());
        uint256 s;
        uint256 b;
        assembly {
            s := mload(add(sp, 32))
            b := mload(add(sp, 64))
        }
        g = gasleft();
        KeccakF1600.permute(s, b);
        console.log("permute", g - gasleft());
        g = gasleft();
        Shake.squeezeBlock(sp);
        console.log("squeezeBlock", g - gasleft());
        bytes memory pk = new bytes(1312);
        g = gasleft();
        Shake.shake256(pk, 64);
        console.log("shake256(1312)", g - gasleft());
    }
}
