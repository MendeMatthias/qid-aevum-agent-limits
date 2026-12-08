// A paid HTTP API in the x402 style: an unpaid request gets HTTP 402 with payment terms, the
// client pays on Aevum, then retries with proof of payment in the X-PAYMENT header.
// The proof here is a transaction hash; the server checks the vault's Paid event on-chain.
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { decodeEventLog, toHex } from 'viem';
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
      const memo = toHex(randomBytes(32));
      pending.set(memo, { path: url.pathname, price: item.price });
      return send(402, {
        x402Version: 1,
        error: 'payment required',
        accepts: [{
          scheme: 'qid-aevum-grant', network: 'aevum-testnet', chainId: 44005,
          asset: TUSD8, payTo, vault, maxAmountRequired: item.price, resource: url.pathname, memo,
        }],
      });
    }

    try {
      const { txHash, memo } = JSON.parse(Buffer.from(String(proof), 'base64').toString());
      const want = pending.get(memo);
      if (!want || want.path !== url.pathname) return send(402, { error: 'unknown or used payment memo' });
      const receipt = await publicClient.getTransactionReceipt({ hash: txHash });
      if (receipt.status !== 'success') return send(402, { error: 'payment transaction failed' });
      const paid = receipt.logs
        .filter((l) => l.address.toLowerCase() === vault.toLowerCase())
        .map((l) => { try { return decodeEventLog({ abi: vaultAbi, ...l }); } catch { return null; } })
        .find((e) => e?.eventName === 'Paid' && e.args.memo === memo);
      if (!paid) return send(402, { error: 'no Paid event with this memo' });
      if (paid.args.payee.toLowerCase() !== payTo.toLowerCase()) return send(402, { error: 'paid someone else' });
      if (paid.args.amount < want.price) return send(402, { error: 'paid too little' });
      pending.delete(memo);
      return send(200, item.body(url.searchParams), { 'x-payment-response': Buffer.from(JSON.stringify({ txHash })).toString('base64') });
    } catch (e) {
      return send(400, { error: 'bad payment proof: ' + e.message });
    }
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}
