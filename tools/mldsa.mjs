#!/usr/bin/env node
// Tiny ML-DSA CLI on @noble/post-quantum, used by the Foundry tests (ffi) and the demo.
//   node tools/mldsa.mjs pk   <44|65> <seedHex32>            -> 0x<publicKey>
//   node tools/mldsa.mjs sign <44|65> <seedHex32> <msgHex>    -> 0x<signature>   (ctx = "")
// The seed is FIPS 204 KeyGen's xi, the same 32 bytes qID feeds to ml_dsa44.keygen.
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const [cmd, set, seedHex, msgHex] = process.argv.slice(2);
const alg = set === '65' ? ml_dsa65 : set === '44' ? ml_dsa44 : null;
const fromHex = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ''), 'hex'));
if (!alg || !seedHex || seedHex.replace(/^0x/, '').length !== 64) {
  console.error('usage: mldsa.mjs pk|sign 44|65 <seedHex32> [msgHex]');
  process.exit(2);
}
const { publicKey, secretKey } = alg.keygen(fromHex(seedHex));
const out = cmd === 'pk' ? publicKey : cmd === 'sign' ? alg.sign(fromHex(msgHex ?? ''), secretKey) : null;
if (!out) process.exit(2);
process.stdout.write('0x' + Buffer.from(out).toString('hex'));
