// The agent side: an HTTP client that, on HTTP 402, pays from the owner's vault under its grant
// and retries. The agent holds only an EOA session key; everything it may spend is bounded by the
// grant the owner signed with ML-DSA, and the vault contract enforces the bounds.
import { sendRaw, artifact, txUrl, fmtUsd } from './lib.mjs';

const vaultAbi = artifact('AgentSpendVault').abi;

export class SpendingAgent {
  constructor({ wallet, vault, grantId, log = console.log }) {
    Object.assign(this, { wallet, vault, grantId, log });
  }

  /** GET a paid resource. Returns { status, body, payment } where payment is the on-chain attempt. */
  async fetchPaid(url) {
    const first = await fetch(url);
    if (first.status !== 402) return { status: first.status, body: await first.json() };
    const terms = (await first.json()).accepts[0];
    this.log(`  402 Payment Required: ${fmtUsd(terms.maxAmountRequired)} to ${terms.payTo} for ${terms.resource}`);
    if (terms.vault.toLowerCase() !== this.vault.toLowerCase() || terms.chainId !== 44005) {
      return { status: 402, body: { error: 'terms do not match my grant' } };
    }
    const payment = await sendRaw(this.wallet, {
      address: this.vault, abi: vaultAbi, functionName: 'pay',
      args: [this.grantId, BigInt(terms.maxAmountRequired), terms.memo], gas: 300_000n,
    });
    this.log(`  vault.pay -> ${payment.ok ? 'paid' : 'REFUSED by the contract: ' + payment.reason}  ${txUrl(payment.hash)}`);
    if (!payment.ok) return { status: 402, body: { error: payment.reason }, payment };
    const proof = Buffer.from(JSON.stringify({ txHash: payment.hash, secret: terms.secret })).toString('base64');
    const second = await fetch(url, { headers: { 'x-payment': proof } });
    return { status: second.status, body: await second.json(), payment };
  }
}
