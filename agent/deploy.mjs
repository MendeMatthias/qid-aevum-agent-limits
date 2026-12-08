#!/usr/bin/env node
// Deploys the key store and a vault to Aevum testnet, registers and expands the owner's
// ML-DSA key on-chain, then funds the vault and the agent. Idempotent: re-running skips done steps.
//   forge build && node agent/deploy.mjs
import {
  publicClient, walletFor, evmAccount, ownerKey, keyIdOf, artifact, erc20Abi, TUSD8,
  loadDeployments, saveDeployments, txUrl, addrUrl, fmtUsd,
} from './lib.mjs';
import { toHex, parseEther, formatEther } from 'viem';

const deployer = evmAccount('deployer');
const agent = evmAccount('agent');
const payee = evmAccount('payee'); // the paid API's receiving address
const w = walletFor(deployer);
const d = loadDeployments();
d.chainId = 44005;
d.txs ??= {};
const log = (...a) => console.log(...a);

async function wait(hash, label) {
  const r = await publicClient.waitForTransactionReceipt({ hash, timeout: 180_000 });
  log(`  ${r.status === 'success' ? 'ok ' : 'FAIL'} ${label}  gas ${r.gasUsed}  ${txUrl(hash)}`);
  if (r.status !== 'success') throw new Error(label + ' failed');
  d.txs[label] = { hash, gasUsed: r.gasUsed.toString(), blockNumber: r.blockNumber.toString() };
  saveDeployments(d);
  return r;
}

async function deploy(name, args = []) {
  const { abi, bytecode } = artifact(name);
  const hash = await w.deployContract({ abi, bytecode, args, gas: 6_000_000n });
  const r = await wait(hash, `deploy ${name}`);
  return r.contractAddress;
}

const bal = await publicClient.getBalance({ address: deployer.address });
log(`deployer ${deployer.address}  ${formatEther(bal)} tQDAY`);
if (bal === 0n) throw new Error('deployer has no tQDAY: claim from https://faucet.qday.info/en first');

// 1. the ML-DSA key store (on-chain FIPS 204 verifier)
d.keyStore ??= await deploy('MLDSAKeyStore');
log(`MLDSAKeyStore ${addrUrl(d.keyStore)}`);
const ks = { address: d.keyStore, abi: artifact('MLDSAKeyStore').abi };

// 2. the owner's qID ML-DSA-44 key: register, then expand row by row (each row is computed
//    on-chain from the registered key, about 5 to 7M gas)
const owner = await ownerKey();
const keyId = keyIdOf(owner.publicKey);
d.owner = { keyId, keySource: owner.source, algorithm: 'ML-DSA-44 (FIPS 204)', publicKeyBytes: owner.publicKey.length };
log(`owner key ${keyId}  (${owner.source})`);
let [set, rowsDone, rowCount, ready] = await publicClient.readContract({ ...ks, functionName: 'keyInfo', args: [keyId] });
if (set === 0) {
  await wait(await w.writeContract({ ...ks, functionName: 'registerKey', args: [toHex(owner.publicKey)], gas: 2_000_000n }), 'registerKey');
  [set, rowsDone, rowCount, ready] = await publicClient.readContract({ ...ks, functionName: 'keyInfo', args: [keyId] });
}
for (let r = 0; r < Number(rowCount); r++) {
  if (rowsDone & (1 << r)) continue;
  await wait(await w.writeContract({ ...ks, functionName: 'expandRow', args: [keyId, BigInt(r)], gas: 12_000_000n }), `expandRow ${r}`);
}
[, , , ready] = await publicClient.readContract({ ...ks, functionName: 'keyInfo', args: [keyId] });
log(`owner key ready on-chain: ${ready}`);

// 3. the vault, holding tUSD8 for the owner
d.vault ??= await deploy('AgentSpendVault', [TUSD8, d.keyStore, keyId]);
log(`AgentSpendVault ${addrUrl(d.vault)}`);

// 4. the precompile-format shim (stateless verify, same ABI as QDay's planned precompile)
d.shim ??= await deploy('MLDSAPrecompileShim');
log(`MLDSAPrecompileShim ${addrUrl(d.shim)}`);

// 5. fund: tUSD8 into the vault, a little gas to the agent's session key
const usd = await publicClient.readContract({ address: TUSD8, abi: erc20Abi, functionName: 'balanceOf', args: [deployer.address] });
const target = BigInt(process.env.VAULT_FUND ?? 4_000_000); // 4 tUSD8
const inVault = await publicClient.readContract({ address: TUSD8, abi: erc20Abi, functionName: 'balanceOf', args: [d.vault] });
if (inVault < target && usd > 0n) {
  const amt = usd < target - inVault ? usd : target - inVault;
  await wait(await w.writeContract({ address: TUSD8, abi: erc20Abi, functionName: 'transfer', args: [d.vault, amt], gas: 200_000n }), 'fund vault');
}
const agentGas = await publicClient.getBalance({ address: agent.address });
if (agentGas < parseEther('0.05')) {
  await wait(await w.sendTransaction({ to: agent.address, value: parseEther('0.1'), gas: 21_000n }), 'gas for agent');
}
d.agent = agent.address;
d.payee = payee.address;
d.token = TUSD8;
saveDeployments(d);
const v = await publicClient.readContract({ address: TUSD8, abi: erc20Abi, functionName: 'balanceOf', args: [d.vault] });
log(`vault holds ${fmtUsd(v)}; agent ${agent.address}; payee (paid API) ${payee.address}`);
