// Shared setup for the deploy script, the demo and the agent: chain, wallets, contracts, owner key.
import { readFileSync, writeFileSync, existsSync, mkdirSync, openSync, writeSync, closeSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  http,
  encodeFunctionData,
  decodeErrorResult,
  keccak256,
  toHex,
} from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const KEY_DIR = process.env.QID_AEVUM_KEYS ?? join(homedir(), '.config', 'qid-aevum');
export const RPC = process.env.AEVUM_RPC ?? 'https://rpc-test.qday.info';
export const EXPLORER = 'https://explorer-test.qday.info';
export const TUSD8 = '0x456569838f1d43009A91ebA4263147Afd7233483'; // pre-deployed by QDay, 6 decimals
export const DEPLOYMENTS = process.env.DEPLOYMENTS_FILE ?? join(ROOT, 'deployments', 'aevum-testnet.json');

export const aevum = defineChain({
  id: 44005,
  name: 'QDay Aevum Testnet',
  nativeCurrency: { name: 'tQDAY', symbol: 'tQDAY', decimals: 18 },
  rpcUrls: { default: { http: [RPC] } },
  blockExplorers: { default: { name: 'Aevum Explorer', url: EXPLORER } },
});

export const publicClient = createPublicClient({ chain: aevum, transport: http(RPC, { timeout: 120_000 }) });

export const txUrl = (h) => `${EXPLORER}/tx/${h}`;
export const addrUrl = (a) => `${EXPLORER}/address/${a}`;
export const fmtUsd = (v) => (Number(v) / 1e6).toFixed(2) + ' tUSD8';

// ---------------------------------------------------------------- secrets on disk, 0600

function writeSecret(path, value) {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const fd = openSync(path, 'w', 0o600);
  writeSync(fd, value);
  closeSync(fd);
}

/** An EVM key kept in KEY_DIR/<name>.key, created on first use. Testnet only. */
export function evmAccount(name) {
  const path = join(KEY_DIR, `${name}.key`);
  if (!existsSync(path)) writeSecret(path, generatePrivateKey());
  return privateKeyToAccount(readFileSync(path, 'utf8').trim());
}

export const walletFor = (account) => createWalletClient({ account, chain: aevum, transport: http(RPC, { timeout: 120_000 }) });

// ---------------------------------------------------------------- the owner's post-quantum key

/**
 * The owner's ML-DSA-44 key.
 * With QID_BUNDLE pointing at a qID build (qid.bundle.js), the key is derived by qID itself:
 * deriveAuthKey(masterSeed, { index: 44005 }), a qID auth-path key reserved here for Aevum.
 * Without it, the same FIPS 204 KeyGen runs on a 32-byte seed with noble. Either way the
 * contract only sees a standard ML-DSA-44 public key.
 */
export async function ownerKey() {
  const seedPath = join(KEY_DIR, 'owner-qid-master.seed');
  if (!existsSync(seedPath)) writeSecret(seedPath, toHex(randomBytes(32)));
  const seed = Uint8Array.from(Buffer.from(readFileSync(seedPath, 'utf8').trim().slice(2), 'hex'));
  const bundle = process.env.QID_BUNDLE ?? join(homedir(), 'repos', 'qid', 'dist', 'qid.bundle.js');
  if (existsSync(bundle)) {
    const qid = await import(bundle);
    const { publicKey, secretKey } = qid.deriveAuthKey(seed, { index: 44005 });
    return { publicKey, secretKey, source: 'qID deriveAuthKey(masterSeed, { index: 44005 })' };
  }
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  return { publicKey, secretKey, source: 'noble ml_dsa44.keygen(seed)' };
}

/** ML-DSA.Sign with the empty context string, the format QDay's planned precompile verifies. */
export const pqSign = (secretKey, messageHex) =>
  toHex(ml_dsa44.sign(Uint8Array.from(Buffer.from(messageHex.slice(2), 'hex')), secretKey));

export const keyIdOf = (publicKey) => keccak256(toHex(publicKey));

// ---------------------------------------------------------------- contracts

export function artifact(name) {
  const j = JSON.parse(readFileSync(join(ROOT, 'out', `${name}.sol`, `${name}.json`), 'utf8'));
  return { abi: j.abi, bytecode: j.bytecode.object };
}

export const erc20Abi = [
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'uint256' }] },
  { type: 'function', name: 'transfer', stateMutability: 'nonpayable', inputs: [{ type: 'address' }, { type: 'uint256' }], outputs: [{ type: 'bool' }] },
];

export function loadDeployments() {
  return existsSync(DEPLOYMENTS) ? JSON.parse(readFileSync(DEPLOYMENTS, 'utf8')) : {};
}

export function saveDeployments(d) {
  mkdirSync(dirname(DEPLOYMENTS), { recursive: true });
  writeFileSync(DEPLOYMENTS, JSON.stringify(d, null, 2) + '\n');
}

/** Every refusal the vault can give, in plain words (also used by the dashboard). */
export const PLAIN = {
  BadPQSignature: 'The owner did not sign exactly this. Someone changed the grant or the signature.',
  GrantExists: 'This grant is already active. A signature cannot be used twice.',
  UnknownGrant: 'There is no such grant.',
  NotGrantAgent: 'Only the agent named in the grant may spend from it.',
  GrantExpired: 'The grant has expired. The owner has to sign a new one.',
  GrantIsRevoked: 'The owner revoked this grant. The agent cannot spend from it any more.',
  ExceedsPerPayment: 'This one payment is bigger than the grant allows per payment.',
  ExceedsLimit: 'This payment would go over what is left of the limit.',
  ZeroAmount: 'A payment must be more than zero.',
  NonceUsed: 'This withdrawal was already made. Signatures are single use.',
  TransferFailed: 'The token transfer failed, for example because the vault is empty.',
};
export const explain = (reason) => (reason ? PLAIN[String(reason).split('(')[0]] ?? '' : '');

/**
 * Sends a contract call WITHOUT simulating first, so a call the contract refuses still lands
 * on-chain as a failed transaction anyone can inspect on the explorer. Returns the receipt and,
 * for a revert, the decoded custom error.
 */
export async function sendRaw(wallet, { address, abi, functionName, args, gas }) {
  const data = encodeFunctionData({ abi, functionName, args });
  let reason = null;
  try {
    await publicClient.call({ account: wallet.account, to: address, data, gas });
  } catch (e) {
    const raw = e?.cause?.data ?? e?.data ?? e?.walk?.((x) => x?.data)?.data;
    try {
      reason = raw ? decodeErrorResult({ abi, data: raw }) : null;
    } catch {
      reason = null;
    }
    reason = reason ? `${reason.errorName}(${(reason.args ?? []).join(', ')})` : e.shortMessage ?? 'reverted';
  }
  const hash = await wallet.sendTransaction({ to: address, data, gas });
  const receipt = await publicClient.waitForTransactionReceipt({ hash, timeout: 180_000 });
  return { hash, receipt, ok: receipt.status === 'success', reason, plain: explain(reason) };
}
