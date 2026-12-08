// Generates deterministic ML-DSA and SHAKE test vectors for the Solidity tests (test/vectors/*.json).
// Keys come from fixed 32-byte seeds with FIPS 204 KeyGen, exactly how qID derives its
// ML-DSA-44 keys (ml_dsa44.keygen(xi)). Signatures are deterministic (no extra entropy).
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { shake128, shake256 } from '@noble/hashes/sha3.js';
import { writeFileSync } from 'node:fs';

const hex = (u) => '0x' + Buffer.from(u).toString('hex');
const enc = new TextEncoder();
const seed = (tag) => shake256(enc.encode('qid-aevum-agent-limits test seed ' + tag), { dkLen: 32 });

function vectors(name, alg) {
  const out = [];
  for (let i = 0; i < 3; i++) {
    const { publicKey, secretKey } = alg.keygen(seed(`${name}/${i}`));
    const msg = enc.encode(`vector ${i}: pay 5 tUSD8 to 0xbeef`.repeat(i + 1));
    const context = i === 1 ? new Uint8Array() : enc.encode('qid-aevum-agent-limits/v1');
    const sig = alg.sign(msg, secretKey, { context, extraEntropy: false });
    if (!alg.verify(sig, msg, publicKey, { context })) throw new Error('self-check failed');
    out.push({ pk: hex(publicKey), msg: hex(msg), ctx: hex(context), sig: hex(sig) });
  }
  return out;
}

const shakeIn = [new Uint8Array(), enc.encode('abc'), new Uint8Array(200).map((_, i) => i), new Uint8Array(168).fill(7), new Uint8Array(136).fill(9)];
const shake = shakeIn.map((m) => ({
  input: hex(m),
  s128: hex(shake128(m, { dkLen: 400 })),
  s256: hex(shake256(m, { dkLen: 300 })),
}));

writeFileSync('test/vectors/mldsa44.json', JSON.stringify({ v: vectors('44', ml_dsa44) }, null, 1));
writeFileSync('test/vectors/mldsa65.json', JSON.stringify({ v: vectors('65', ml_dsa65) }, null, 1));
writeFileSync('test/vectors/shake.json', JSON.stringify({ v: shake }, null, 1));
console.log('wrote test/vectors/{mldsa44,mldsa65,shake}.json');
