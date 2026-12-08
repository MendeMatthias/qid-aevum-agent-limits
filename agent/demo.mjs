#!/usr/bin/env node
// The end-to-end demo on Aevum testnet (run agent/deploy.mjs first):
//   1. the owner signs a spending grant with a qID ML-DSA-44 key; the contract verifies it on-chain
//   2. PASS       the agent buys from a paid API, inside its limit
//   3. OVER LIMIT the agent tries to spend more than is left; the contract refuses
//   4. FORGED     the agent edits its grant (limit 2 -> 500) and reuses the owner's signature;
//                 the on-chain ML-DSA check fails
//   5. REVOKE     the owner revokes with another ML-DSA signature; the agent is stopped
//   6. The same signature checked through the precompile-format shim (stateless, eth_call)
// Every refused action is sent as a real transaction, so the failures are visible on the explorer.
import {
  publicClient, walletFor, evmAccount, ownerKey, pqSign, keyIdOf, artifact, sendRaw,
  loadDeployments, saveDeployments, txUrl, addrUrl, fmtUsd,
} from './lib.mjs';
import { startPaidApi } from './paid-api.mjs';
import { SpendingAgent } from './agent.mjs';
import { keccak256, toHex, stringToHex, encodeAbiParameters, decodeAbiParameters } from 'viem';

const d = loadDeployments();
if (!d.vault) throw new Error('run agent/deploy.mjs first');
const vaultAbi = artifact('AgentSpendVault').abi;
const V = { address: d.vault, abi: vaultAbi };
const agentWallet = walletFor(evmAccount('agent'));
const relayer = walletFor(evmAccount('deployer'));
const owner = await ownerKey();
const bar = (t) => console.log(`\n=== ${t} ${'='.repeat(Math.max(0, 70 - t.length))}`);
const run = { startedAt: new Date().toISOString(), steps: [] };
const record = (name, r, extra = {}) => {
  if (!r.ok && r.plain) console.log(`  in plain words: ${r.plain}`);
  run.steps.push({ name, tx: r.hash, ok: r.ok, reason: r.reason, plain: r.plain, gasUsed: r.receipt.gasUsed.toString(), ...extra });
  d.demo = run;
  saveDeployments(d);
};

console.log(`vault ${addrUrl(d.vault)}\nverifier (MLDSAKeyStore) ${addrUrl(d.keyStore)}`);
console.log(`owner key: ML-DSA-44, keyId ${keyIdOf(owner.publicKey)}\n  derived with ${owner.source}`);
console.log(`vault balance ${fmtUsd(await publicClient.readContract({ ...V, functionName: 'balance' }))}`);

// ---------------------------------------------------------------- 1. owner signs a grant
bar('1. owner signs a spending grant (ML-DSA-44, post-quantum)');
const grant = {
  agent: agentWallet.account.address,
  payee: d.payee,
  limit: 2_000_000n, // 2 tUSD8 in total
  maxPerPayment: 2_000_000n,
  validUntil: BigInt(Math.floor(Date.now() / 1000) + 24 * 3600),
  nonce: BigInt(Math.floor(Date.now() / 1000)),
  purpose: keccak256(stringToHex('research agent: buy weather data from the paid API, max 2 tUSD8 for 24h')),
};
const message = await publicClient.readContract({ ...V, functionName: 'grantMessage', args: [grant] });
const ownerSig = pqSign(owner.secretKey, message);
console.log(`grant: agent ${grant.agent}\n       payee ${grant.payee}\n       limit ${fmtUsd(grant.limit)}, expires in 24h`);
console.log(`ML-DSA-44 signature: ${(ownerSig.length - 2) / 2} bytes (an ECDSA signature is 65)`);
const act = await sendRaw(agentWallet, { ...V, functionName: 'activate', args: [grant, ownerSig], gas: 9_000_000n });
console.log(`activate: ${act.ok ? 'ML-DSA signature verified ON-CHAIN, grant active' : 'FAILED ' + act.reason}  gas ${act.receipt.gasUsed}\n  ${txUrl(act.hash)}`);
record('activate grant (ML-DSA-44 verified on-chain)', act);
if (!act.ok) process.exit(1);
const grantId = await publicClient.readContract({ ...V, functionName: 'grantId', args: [grant] });

// ---------------------------------------------------------------- 2. pass
bar('2. PASS: the agent buys from a paid API inside its limit');
const api = await startPaidApi({ vault: d.vault, payTo: d.payee });
const API = `http://127.0.0.1:${api.address().port}`;
const agent = new SpendingAgent({ wallet: agentWallet, vault: d.vault, grantId });
const r1 = await agent.fetchPaid(`${API}/v1/forecast?city=Dubai`);
console.log(`  HTTP ${r1.status}: ${JSON.stringify(r1.body)}`);
record('PASS: agent pays 1 tUSD8 for the forecast', r1.payment, { http: r1.status });
console.log(`  left under the grant: ${fmtUsd(await publicClient.readContract({ ...V, functionName: 'remaining', args: [grantId] }))}`);

// ---------------------------------------------------------------- 3. over the limit
bar('3. OVER LIMIT: the agent tries to buy a 1.5 tUSD8 dataset with 1 tUSD8 left');
const r2 = await agent.fetchPaid(`${API}/v1/dataset`);
console.log(`  HTTP ${r2.status}: ${JSON.stringify(r2.body)}`);
record('OVER LIMIT: 1.5 tUSD8 with 1 left, refused', r2.payment, { http: r2.status });
api.close();

// ---------------------------------------------------------------- 4. forged grant
bar('4. FORGED: the agent edits its grant to 500 tUSD8 and reuses the owner signature');
const forged = { ...grant, limit: 500_000_000n, maxPerPayment: 500_000_000n, nonce: grant.nonce + 1n };
const r3 = await sendRaw(agentWallet, { ...V, functionName: 'activate', args: [forged, ownerSig], gas: 9_000_000n });
console.log(`  activate(forged): ${r3.ok ? 'ACCEPTED (bug!)' : 'refused: ' + r3.reason}  gas ${r3.receipt.gasUsed}\n  ${txUrl(r3.hash)}`);
record('FORGED: edited limit + reused signature, refused', r3);

// ---------------------------------------------------------------- 5. revoke
bar('5. REVOKE: the owner revokes the grant with a second ML-DSA signature');
const revokeMsg = await publicClient.readContract({ ...V, functionName: 'revokeMessage', args: [grantId] });
const rv = await sendRaw(relayer, { ...V, functionName: 'revoke', args: [grantId, pqSign(owner.secretKey, revokeMsg)], gas: 9_000_000n });
console.log(`  revoke: ${rv.ok ? 'ok' : 'FAILED ' + rv.reason}  ${txUrl(rv.hash)}`);
record('REVOKE: owner revokes (ML-DSA-44 verified on-chain)', rv);
const r4 = await sendRaw(agentWallet, { ...V, functionName: 'pay', args: [grantId, 100_000n, toHex('after revoke', { size: 32 })], gas: 300_000n });
console.log(`  agent pays 0.1 after revoke: ${r4.ok ? 'PAID (bug!)' : 'refused: ' + r4.reason}  ${txUrl(r4.hash)}`);
record('after revoke: agent payment refused', r4);

// ---------------------------------------------------------------- 6. precompile-format shim
bar('6. the same grant signature through the precompile-format shim (stateless, eth_call)');
if (d.shim) {
  const input = encodeAbiParameters([{ type: 'bytes' }, { type: 'bytes' }, { type: 'bytes' }], [toHex(owner.publicKey), message, ownerSig]);
  try {
    const out = await publicClient.call({ to: d.shim, data: input, gas: 29_000_000n });
    const [valid] = decodeAbiParameters([{ type: 'bool' }], out.data);
    console.log(`  shim says valid = ${valid} (abi.encode(pk, msg, sig) -> abi.encode(bool), like QDay's planned ML-DSA precompile)`);
    run.shim = { valid };
  } catch (e) {
    console.log(`  shim call failed: ${e.shortMessage ?? e.message}`);
    run.shim = { error: e.shortMessage ?? e.message };
  }
}

run.finishedAt = new Date().toISOString();
d.demo = run;
saveDeployments(d);
bar('summary');
for (const s of run.steps) console.log(`${s.ok ? 'success' : 'reverted'}  ${s.name}  ${txUrl(s.tx)}`);
