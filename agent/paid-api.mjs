// A paid HTTP API in the x402 style: an unpaid request gets HTTP 402 with payment terms, the
// client pays on Aevum, then retries with proof of payment in the X-PAYMENT header.
// The proof is a transaction hash plus a secret: the 402 response hands the requester a random
// secret and asks for memo = keccak256(secret) in the on-chain payment. Only the requester knows the
// secret, so nobody watching the chain can redeem someone else's payment. Memos are single use.
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { decodeEventLog, toHex, keccak256 } from 'viem';
import { publicClient, artifact, TUSD8 } from './lib.mjs';

const vaultAbi = artifact('AgentSpendVault').abi;

export const CATALOG = {
  '/v1/forecast': { price: 1_000_000n, body: (q) => ({ city: q.get('city') ?? 'Dubai', tomorrow: 'sunny, 27 C, wind 12 km/h', source: 'demo data' }) },
  '/v1/dataset': { price: 1_500_000n, body: () => ({ rows: 10_000, note: 'premium dataset (demo)' }) },
};

export function startPaidApi({ vault, payTo, port = 0 }) {
  const pending = new Map(); // memo -> { path, price }, single use

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const item = CATALOG[url.pathname];
    const send = (code, obj, headers = {}) => {
      res.writeHead(code, { 'content-type': 'application/json', ...headers });
      res.end(JSON.stringify(obj, (_, v) => (typeof v === 'bigint' ? v.toString() : v)));
    };
    if (!item) return send(404, { error: 'not found' });

    const proof = req.headers['x-payment'];
    if (!proof) {
      const secret = toHex(randomBytes(32));
      const memo = keccak256(secret);
      pending.set(memo, { path: url.pathname, price: item.price });
      return send(402, {
        x402Version: 1,
        error: 'payment required',
        accepts: [{
          scheme: 'qid-aevum-grant', network: 'aevum-testnet', chainId: 44005,
          asset: TUSD8, payTo, vault, maxAmountRequired: item.price, resource: url.pathname, memo, secret,
        }],
      });
    }

    let memo;
    let want;
    try {
      const { txHash, secret } = JSON.parse(Buffer.from(String(proof), 'base64').toString());
      memo = keccak256(secret);
      want = pending.get(memo);
      if (!want || want.path !== url.pathname) return send(402, { error: 'unknown or used payment memo' });
      pending.delete(memo); // claim before any await, so one payment opens one response
      const fail = (error) => {
        pending.set(memo, want); // give the memo back: the requester may retry with a good tx
        return send(402, { error });
      };
      const receipt = await publicClient.getTransactionReceipt({ hash: txHash });
      if (receipt.status !== 'success') return fail('payment transaction failed');
      const paid = receipt.logs
        .filter((l) => l.address.toLowerCase() === vault.toLowerCase())
        .map((l) => { try { return decodeEventLog({ abi: vaultAbi, ...l }); } catch { return null; } })
        .find((e) => e?.eventName === 'Paid' && e.args.memo === memo);
      if (!paid) return fail('no Paid event with this memo');
      if (paid.args.payee.toLowerCase() !== payTo.toLowerCase()) return fail('paid someone else');
      if (paid.args.amount < want.price) return fail('paid too little');
      return send(200, item.body(url.searchParams), { 'x-payment-response': Buffer.from(JSON.stringify({ txHash })).toString('base64') });
    } catch (e) {
      if (memo && want && !pending.has(memo)) pending.set(memo, want);
      return send(400, { error: 'bad payment proof: ' + e.message });
    }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}
