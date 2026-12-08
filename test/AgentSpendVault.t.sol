// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {MLDSAKeyStore} from "../src/MLDSAKeyStore.sol";
import {AgentSpendVault, IERC20} from "../src/AgentSpendVault.sol";
import {IPQVerifier} from "../src/interfaces/IPQVerifier.sol";

contract TestUSD {
    string public constant symbol = "tUSD8";
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }
}

/// The three demo scenarios (pass, over limit, forged signature) plus the edges around them.
/// Owner signatures are real ML-DSA-44 signatures made by tools/mldsa.mjs (noble) through ffi.
contract AgentSpendVaultTest is Test {
    string constant OWNER_SEED = "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
    string constant ATTACKER_SEED = "0x6666666666666666666666666666666666666666666666666666666666666666";

    MLDSAKeyStore ks;
    AgentSpendVault vault;
    TestUSD usd;
    address agent = makeAddr("agent");
    address payee = makeAddr("api-provider");

    function _pk(string memory seed) internal returns (bytes memory) {
        string[] memory cmd = new string[](5);
        (cmd[0], cmd[1], cmd[2], cmd[3], cmd[4]) = ("node", "tools/mldsa.mjs", "pk", "44", seed);
        return vm.ffi(cmd);
    }

    function _sign(string memory seed, bytes memory message) internal returns (bytes memory) {
        string[] memory cmd = new string[](6);
        (cmd[0], cmd[1], cmd[2], cmd[3], cmd[4], cmd[5]) =
        ("node", "tools/mldsa.mjs", "sign", "44", seed, vm.toString(message));
        return vm.ffi(cmd);
    }

    function setUp() public {
        vm.warp(1_800_000_000);
        ks = new MLDSAKeyStore();
        bytes32 keyId = ks.registerKey(_pk(OWNER_SEED));
        for (uint256 r; r < 4; ++r) {
            ks.expandRow(keyId, r);
        }
        usd = new TestUSD();
        vault = new AgentSpendVault(IERC20(address(usd)), IPQVerifier(address(ks)), keyId);
        usd.mint(address(vault), 10e6);
    }

    function _grant() internal view returns (AgentSpendVault.Grant memory) {
        return AgentSpendVault.Grant({
            agent: agent,
            payee: payee,
            limit: 3e6, // 3 tUSD8
            maxPerPayment: 2e6,
            validUntil: uint64(block.timestamp + 1 days),
            nonce: 1,
            purpose: keccak256("research agent: pay the weather API")
        });
    }

    function _activate(AgentSpendVault.Grant memory g) internal returns (bytes32) {
        bytes memory sig = _sign(OWNER_SEED, vault.grantMessage(g));
        uint256 gas = gasleft();
        bytes32 id = vault.activate(g, sig);
        console.log("activate gas (ML-DSA-44 verify on-chain)", gas - gasleft());
        return id;
    }

    // Scenario 1: inside the limit, the agent pays.
    function test_pass_agent_pays_within_limit() public {
        bytes32 id = _activate(_grant());
        vm.prank(agent);
        uint256 gas = gasleft();
        vault.pay(id, 1.5e6, "invoice-1");
        console.log("pay gas", gas - gasleft());
        assertEq(usd.balanceOf(payee), 1.5e6);
        assertEq(vault.remaining(id), 1.5e6);
        vm.prank(agent);
        vault.pay(id, 1.5e6, "invoice-2");
        assertEq(usd.balanceOf(payee), 3e6);
    }

    // Scenario 2: over the limit, the chain refuses.
    function test_fail_over_limit() public {
        bytes32 id = _activate(_grant());
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(AgentSpendVault.ExceedsPerPayment.selector, 2.5e6, 2e6));
        vault.pay(id, 2.5e6, "too big");
        vault.pay(id, 2e6, "ok");
        vm.expectRevert(abi.encodeWithSelector(AgentSpendVault.ExceedsLimit.selector, 1.5e6, 1e6));
        vault.pay(id, 1.5e6, "over total");
        vm.stopPrank();
        assertEq(usd.balanceOf(payee), 2e6);
    }

    // Scenario 3a: the agent edits its grant (limit 3 -> 500) and reuses the owner's signature.
    function test_fail_forged_grant_edited_limit() public {
        AgentSpendVault.Grant memory g = _grant();
        bytes memory sig = _sign(OWNER_SEED, vault.grantMessage(g));
        g.limit = 500e6;
        vm.expectRevert(AgentSpendVault.BadPQSignature.selector);
        vault.activate(g, sig);
    }

    // Scenario 3b: a grant signed by a different ML-DSA key.
    function test_fail_forged_grant_wrong_key() public {
        AgentSpendVault.Grant memory g = _grant();
        bytes memory sig = _sign(ATTACKER_SEED, vault.grantMessage(g));
        vm.expectRevert(AgentSpendVault.BadPQSignature.selector);
        vault.activate(g, sig);
    }

    // Scenario 3c: a valid signature with one bit flipped.
    function test_fail_forged_grant_bitflip() public {
        AgentSpendVault.Grant memory g = _grant();
        bytes memory sig = _sign(OWNER_SEED, vault.grantMessage(g));
        sig[1000] ^= 0x02;
        vm.expectRevert(AgentSpendVault.BadPQSignature.selector);
        vault.activate(g, sig);
    }

    function test_fail_payee_is_fixed_and_only_agent_can_pay() public {
        bytes32 id = _activate(_grant());
        vm.expectRevert(AgentSpendVault.NotGrantAgent.selector);
        vault.pay(id, 1e6, "stranger");
        assertEq(usd.balanceOf(payee), 0);
    }

    function test_fail_expired() public {
        bytes32 id = _activate(_grant());
        vm.warp(block.timestamp + 1 days);
        vm.prank(agent);
        vm.expectRevert(AgentSpendVault.GrantExpired.selector);
        vault.pay(id, 1e6, "late");
    }

    function test_revoke_stops_the_agent() public {
        bytes32 id = _activate(_grant());
        vault.revoke(id, _sign(OWNER_SEED, vault.revokeMessage(id)));
        vm.prank(agent);
        vm.expectRevert(AgentSpendVault.GrantIsRevoked.selector);
        vault.pay(id, 1e6, "after revoke");
    }

    function test_revoke_needs_owner_signature() public {
        bytes32 id = _activate(_grant());
        bytes memory bad = _sign(ATTACKER_SEED, vault.revokeMessage(id));
        vm.expectRevert(AgentSpendVault.BadPQSignature.selector);
        vault.revoke(id, bad);
    }

    function test_grant_cannot_be_replayed() public {
        AgentSpendVault.Grant memory g = _grant();
        bytes memory sig = _sign(OWNER_SEED, vault.grantMessage(g));
        vault.activate(g, sig);
        vm.expectRevert(AgentSpendVault.GrantExists.selector);
        vault.activate(g, sig);
    }

    function test_withdraw_owner_signed_once() public {
        address to = makeAddr("owner-cold");
        bytes memory sig = _sign(OWNER_SEED, vault.withdrawMessage(to, 4e6, 7));
        vault.withdraw(to, 4e6, 7, sig);
        assertEq(usd.balanceOf(to), 4e6);
        vm.expectRevert(AgentSpendVault.NonceUsed.selector);
        vault.withdraw(to, 4e6, 7, sig);
        bytes memory sig2 = _sign(OWNER_SEED, vault.withdrawMessage(to, 4e6, 8));
        vm.expectRevert(AgentSpendVault.BadPQSignature.selector);
        vault.withdraw(to, 5e6, 8, sig2); // amount changed after signing
    }
}
