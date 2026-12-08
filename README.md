# qID on Aevum: post-quantum spending limits for AI agents

An AI agent can spend its owner's stablecoins only inside a limit the owner signed with a
**post-quantum key**. The signature (ML-DSA, NIST FIPS 204) is verified **on-chain, in Solidity,
on QDay Aevum testnet**. Edit the grant, forge the signature or spend past the limit, and the
chain refuses.

- Live dashboard and in-browser check: **https://mendematthias.github.io/qid-aevum-agent-limits/**
- Demo video (2.5 min, the live testnet run): **https://mendematthias.github.io/qid-aevum-agent-limits/demo.mp4**
- Contracts on Aevum testnet (chain 44005): see [Deployments](#deployments-aevum-testnet-chain-44005)
- Built for the Aevum Builder Challenge #1 (QDay, DoraHacks), 16 Nov to 11 Dec 2026

## The problem

AI agents now pay for things: APIs, data, compute, other agents. Today that means giving the agent
a wallet key, and a key inside an agent can be stolen, leaked in a log, or talked out of the agent
by a prompt injection. Whoever holds it can spend everything.

The owner's authority is the part that has to last. Wallets sign with ECDSA, which a large quantum
computer breaks, and "harvest now, forge later" means every signature published today is future
attack surface. QDay is building a post-quantum chain for exactly this reason, but its ML-DSA
precompile and post-quantum accounts are planned for Phase 2 and are not live on the testnet yet.

## What this does

1. **The owner signs a grant** with an ML-DSA-44 key: *this agent may pay this payee up to this
   much until this time.* In our deployment the key is derived by **qID**, a post-quantum identity
   module (`deriveAuthKey(masterSeed, { index: 44005 })`). The signature is 2,420 bytes.
2. **The contract verifies ML-DSA on-chain.** `AgentSpendVault.activate` asks `MLDSAKeyStore`, a
   FIPS 204 verifier written in Solidity for this project, whether the owner signed exactly these
   bytes. About **5.2M gas**, once per grant.
3. **The agent pays per request.** A paid API answers `HTTP 402 Payment Required`; the agent calls
   `vault.pay(grant, amount, memo)` (about 97k gas on testnet, no post-quantum check needed per payment) and
   retries with the transaction hash. The API checks the `Paid` event on-chain and serves the data.
4. **The limits hold.** Over the limit, wrong payee, expired, revoked, or a grant the agent edited:
   the contract refuses. The agent's key can only ever pay the named payee, up to what is left.

The owner never needs an ECDSA key in this flow: grants, revocations and withdrawals are all
ML-DSA signatures checked on-chain, and anyone can relay them.

## Demo scenarios (on Aevum testnet)

`node agent/demo.mjs` runs the full story and sends every refused action as a real transaction, so
the failures are visible on the explorer, not just in a simulation:

| # | Scenario | Result | Enforced by |
|---|---|---|---|
| 1 | Owner signs a 2 tUSD8 grant, agent activates it | success, ML-DSA verified on-chain | `MLDSAKeyStore.verify` |
| 2 | **Pass**: agent buys a 1 tUSD8 forecast from the paid API | success, HTTP 200 | `AgentSpendVault.pay` |
| 3 | **Over limit**: agent tries a 1.5 tUSD8 dataset with 1 tUSD8 left | reverts `ExceedsLimit` | `AgentSpendVault.pay` |
| 4 | **Forged**: agent changes its limit to 500 and reuses the owner's signature | reverts `BadPQSignature` | ML-DSA check on-chain |
| 5 | Owner revokes with a second ML-DSA signature; agent tries again | revoke succeeds, payment reverts `GrantIsRevoked` | `AgentSpendVault.revoke` |
| 6 | Same grant signature through the precompile-format shim | `valid = true` | `MLDSAPrecompileShim` (eth_call) |

Transaction links for our run are under [Deployments](#deployments-aevum-testnet-chain-44005).

## Architecture

```
 owner (human)                        agent (AI, EOA session key)             paid API (payee)
 qID master seed                             |                                       |
   | deriveAuthKey(index 44005)              |  GET /v1/forecast                     |
   v                                         |-------------------------------------->|
 ML-DSA-44 key --- signs Grant ------------> |  402 {payTo, amount, memo=H(secret)}  |
 (agent, payee, limit, max, expiry, nonce)   |<--------------------------------------|
                                             |                                       |
                      activate(grant, sig)   |                                       |
  +------------------------------------------v---------------+                       |
  | AgentSpendVault (holds tUSD8)                            |                       |
  |   activate: verifier.verify(ownerKeyId, grantBytes, sig) --> MLDSAKeyStore       |
  |   pay:      agent only, payee only, <= limit, < expiry   |    FIPS 204 in        |
  |   revoke / withdraw: ML-DSA signed by the owner          |    Solidity           |
  +---------------------------------+------------------------+                       |
                                    | Paid(grant, payee, amount, memo)               |
                                    +--------------- tUSD8 ------------------------->|
                                             |  GET + X-PAYMENT {txHash, secret}     |
                                             |-------------------------------------->| checks Paid
                                             |  200 data                             | event on Aevum
                                             |<--------------------------------------|
```

The same flow as a sequence:

```mermaid
sequenceDiagram
    participant O as Owner (qID ML-DSA key)
    participant A as AI agent (session key)
    participant V as AgentSpendVault
    participant K as MLDSAKeyStore
    participant P as Paid API
    O->>A: grant + ML-DSA signature (off-chain)
    A->>V: activate(grant, sig)
    V->>K: verify(ownerKeyId, grantBytes, sig)
    K-->>V: true (FIPS 204, in Solidity)
    A->>P: GET /v1/forecast
    P-->>A: 402 {payTo, amount, memo}
    A->>V: pay(grantId, amount, memo)
    V->>P: tUSD8 transfer, Paid event
    A->>P: GET + X-PAYMENT {txHash, secret}
    P-->>A: 200 data (after checking Paid on-chain)
```

Contracts (`src/`):

| Contract | Role |
|---|---|
| `mldsa/MLDSA.sol` | ML-DSA verification (FIPS 204 Algorithms 3 and 8) for ML-DSA-44 and ML-DSA-65: NTT, SampleInBall, ExpandA, UseHint, w1Encode, hint unpacking, norm checks |
| `mldsa/Shake.sol`, `mldsa/KeccakF1600.sol` | SHAKE128 / SHAKE256 (FIPS 202). The EVM's KECCAK256 opcode uses other padding and a fixed output length, so the permutation is generated Yul (`tools/gen_keccak.py`) |
| `MLDSAKeyStore.sol` | Registers ML-DSA public keys, expands each once on-chain, verifies against it. Implements `IPQVerifier` |
| `AgentSpendVault.sol` | Holds tUSD8: grants, payments, revocation, withdrawal |
| `MLDSAPrecompileShim.sol` | Same call format as QDay's planned ML-DSA precompile: `abi.encode(pk, msg, sig)` in, `abi.encode(bool)` out |
| `interfaces/IPQVerifier.sol` | The one function the vault needs, so it can move to the real precompile later |

Agent side (`agent/`): `deploy.mjs`, `demo.mjs`, `agent.mjs` (the paying client), `paid-api.mjs`
(the x402-style API), `lib.mjs` (chain, keys, qID loading). Dashboard: `docs/index.html`.

## How it uses Aevum

| Aevum piece | How this project uses it |
|---|---|
| Aevum testnet (chain 44005, 30M block gas) | All four contracts run there; every scenario, including each refusal, is a real transaction |
| tUSD8 (`0x4565…3483`, 6 decimals) | The vault holds tUSD8 and pays it out under grants |
| The planned ML-DSA-65 precompile (Phase 2) | `MLDSAPrecompileShim` answers the same call format today; `IPQVerifier` is the swap point |
| Post-quantum accounts (roadmap) | The owner already acts only through ML-DSA signatures; any EOA can relay them |
| Spending limits, scoped session keys | The grant is a scoped session: one agent key, one payee, a total cap, a per-payment cap, an expiry, revocable |
| x402 payments | The paid API answers HTTP 402 with x402-style terms; the agent pays from the vault and proves it with the tx hash |

### Using the verifier from your own contract

```solidity
import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

// keyId = keccak256(publicKey), registered once in MLDSAKeyStore and expanded with expandRow
bool ok = IPQVerifier(keyStore).verify(keyId, message, mldsaSignature);
```

Stateless, in the format of QDay's planned precompile:

```solidity
(bool success, bytes memory out) = shim.staticcall{gas: 29_000_000}(abi.encode(publicKey, message, signature));
bool valid = success && abi.decode(out, (bool));
```

### The paid API exchange

```http
GET /v1/forecast?city=Dubai

HTTP/1.1 402 Payment Required
{ "x402Version": 1, "error": "payment required",
  "accepts": [{ "scheme": "qid-aevum-grant", "network": "aevum-testnet", "chainId": 44005,
                "asset": "<tUSD8>", "payTo": "<payee>", "vault": "<vault>", "maxAmountRequired": "1000000",
                "resource": "/v1/forecast", "memo": "keccak256(secret)", "secret": "0x…" }] }
```

The agent calls `vault.pay(grantId, 1000000, memo)`, then repeats the request with
`X-PAYMENT: base64({"txHash": "0x…", "secret": "0x…"})`. The API reads the receipt from Aevum,
checks the `Paid` event (vault, payee, amount, memo), marks the memo used and answers `200`.

### Refusals in plain words

The demo and the dashboard print these next to the contract error:

| Contract error | What it means |
|---|---|
| `BadPQSignature` | The owner did not sign exactly this. Someone changed the grant or the signature. |
| `ExceedsLimit` | This payment would go over what is left of the limit. |
| `ExceedsPerPayment` | This one payment is bigger than the grant allows per payment. |
| `GrantIsRevoked` | The owner revoked this grant. The agent cannot spend from it any more. |
| `GrantExpired` | The grant has expired. The owner has to sign a new one. |
| `NotGrantAgent` | Only the agent named in the grant may spend from it. |
| `GrantExists` | This grant is already active. A signature cannot be used twice. |
| `NonceUsed` | This withdrawal was already made. Signatures are single use. |

## On-chain ML-DSA: how, and what it costs

QDay documents an ML-DSA-65 precompile for Phase 2; it is not on the testnet. So this project
verifies ML-DSA in plain Solidity, written from FIPS 204 during the challenge.

The expensive part of verification is **ExpandA**: rebuilding the public matrix A from a 32-byte
seed with SHAKE128, about 80 Keccak permutations for ML-DSA-44 and 150 for ML-DSA-65. It depends
only on the public key, so `MLDSAKeyStore` does it **once per key**: anyone may call
`expandRow(keyId, r)`, the contract computes row r from the registered key itself (no trusted
input) and stores A-hat and NTT(t1 * 2^d) as contract bytecode, read back with `EXTCODECOPY`.
Every later verification skips ExpandA.

Gas, measured with `forge test` (testnet receipts are under Deployments):

| Operation | ML-DSA-44 (qID) | ML-DSA-65 (QDay's choice) |
|---|---|---|
| `registerKey` | 0.41M | 0.55M |
| `expandRow`, per row, one time | 3.9M (4 rows) | 4.8M (6 rows) |
| `verify` with the expanded key | **4.8M** | **6.4M** |
| stateless verify (`MLDSAPrecompileShim`) | 17.2M | 28.7M |
| `AgentSpendVault.activate` (grant + verify) | 5.2M | |
| `AgentSpendVault.pay` | 94k | 97k on testnet |

Aevum's block gas limit is 30M, so everything fits in one transaction, stateless ML-DSA-65
included. A Keccak-f[1600] permutation costs about 83k gas (theta, rho, pi and chi fused per plane,
double-buffered, generated by `tools/gen_keccak.py`).

### Correctness

- `test/MLDSA.t.sol`: SHAKE128/256 against FIPS 202 outputs. ML-DSA-44 and ML-DSA-65 signatures
  made by **@noble/post-quantum** (an independent implementation) verify. Flipped bits in c~, z and
  the hint, another message, another context and another key are all rejected. Malformed lengths
  return `false` instead of reverting.
- `test/KeyStore.t.sol`: expanded-key verification gives the same answers; the shim speaks the
  documented precompile format.
- `test/AgentSpendVault.t.sol`: the scenarios above plus replay, wrong agent, expiry, revoke and
  withdraw, with real ML-DSA signatures produced through `ffi`.

```bash
forge test        # 20 tests
```

## qID

qID is a post-quantum identity module for BTX by the same author (ML-DSA and SLH-DSA signatures,
ML-KEM encryption). Its passkey sign-in, qID Login, runs on [login.qid.dev](https://login.qid.dev)
and on bonuz ID (Beta). It is used here **as a library only**; qID's source is not part of this
repository.

The deploy and demo scripts load a local qID build when present (`QID_BUNDLE`, default
`~/repos/qid/dist/qid.bundle.js`) and derive the owner key with
`deriveAuthKey(masterSeed, { index: 44005 })`: qID's auth-only ML-DSA-44 key, which is never a BTX
spend leaf. Index 44005 is kept for Aevum. The deployed key was derived with qID 0.4.0, and qID
0.7.1-dev (8 Dec 2026) derives the same key, keyId `0x8a05…c42d`. Without qID, the scripts run the
same FIPS 204 KeyGen with noble. The contracts accept any standard ML-DSA-44 or ML-DSA-65 public key.

One gap, said plainly: qID 0.7 makes hash-based keys (SLH-DSA) the default for sign-in, so an
identity survives if ML-DSA is ever switched off. This entry uses qID's ML-DSA key because ML-DSA is
what Aevum plans to verify natively. An SLH-DSA verifier on Aevum is not part of this entry.

## Run it

Requirements: Foundry and Node 22 or later.

```bash
git clone --recurse-submodules https://github.com/MendeMatthias/qid-aevum-agent-limits
cd qid-aevum-agent-limits
npm install
forge build && forge test
```

On Aevum testnet (testnet tokens only; keys are created under `~/.config/qid-aevum/`, mode 0600):

```bash
node agent/deploy.mjs   # prints the deployer address; fund it at https://faucet.qday.info/en first
node agent/demo.mjs     # the six scenarios, with explorer links
```

Without a faucet, a local chain that behaves like Aevum (chain id 44005, 30M gas) works:

```bash
anvil --chain-id 44005 --gas-limit 30000000 --port 8601
AEVUM_RPC=http://127.0.0.1:8601 QID_AEVUM_KEYS=/tmp/qid-aevum-keys DEPLOYMENTS_FILE=/tmp/deploy.json node agent/deploy.mjs
```

Settings (all optional):

| Variable | Default | What it does |
|---|---|---|
| `AEVUM_RPC` | `https://rpc-test.qday.info` | JSON-RPC endpoint |
| `QID_AEVUM_KEYS` | `~/.config/qid-aevum` | Where the deployer, agent, payee and owner keys live (0600 files) |
| `DEPLOYMENTS_FILE` | `deployments/aevum-testnet.json` | Where addresses and transaction hashes are recorded |
| `QID_BUNDLE` | `~/repos/qid/dist/qid.bundle.js` | Local qID build used to derive the owner key; noble is used when it is absent |
| `VAULT_FUND` | `4000000` (4 tUSD8) | How much tUSD8 the deploy script moves into the vault |

On anvil, give the deployer ETH with `anvil_setBalance` and place a token at the tUSD8 address with
`anvil_setCode` (the `TestUSD` contract from the tests works). If your DNS cannot resolve
`rpc-test.qday.info`, `node tools/rpc-proxy.mjs` forwards `http://127.0.0.1:8545` to it via 1.1.1.1.

## Security notes and honest limits

- **Testnet prototype, not audited.** The ML-DSA verifier is checked against an independent
  implementation, but no third party has reviewed it. Do not hold real value with it.
- **The agent key is ECDSA.** It is a session key with a hard cap: the worst case is losing what is
  left of one grant. The owner's authority (grant, revoke, withdraw) is post-quantum.
- **Gas.** Activating a grant costs about 5.2M gas because the verification runs in Solidity.
  Payments under a grant are cheap. When QDay ships its ML-DSA precompile, an `IPQVerifier`
  adapter that calls it replaces `MLDSAKeyStore` without changing keys or grants.
- **Parameter sets.** qID's BTX login and auth keys are ML-DSA-44; QDay's planned precompile is ML-DSA-65. Both are
  supported, chosen by public key length.
- **Replay.** Grant messages are bound to the chain id and vault address, carry a nonce and a type
  hash; an activated grant cannot be activated again; withdrawals use single-use nonces.
- **Paid API proofs** are bound to the requester: the on-chain memo is `keccak256(secret)` and only
  the requester received the secret. Memos are single use.

## Where this goes next

- **The real precompile.** When QDay ships its ML-DSA-65 precompile (Phase 2), a 20-line
  `IPQVerifier` adapter replaces `MLDSAKeyStore`. Activation drops from about 5M gas to whatever
  the precompile charges; grants, the vault and the agent do not change.
- **Session keys and agent identity.** The agent's ECDSA session key can become an ERC-4337 session
  key with its own spending cap, and the grant can name an ERC-8004 agent identity instead of an
  address once that lands on Aevum.
- **x402 everywhere.** The paid API here speaks a small x402-style protocol. The same grant check
  fits any x402 facilitator: the facilitator asks the vault, not the agent, whether a payment is
  allowed.
- **Who pays for this.** Teams that run agents with real budgets: API marketplaces, data vendors,
  agent platforms. The vault is the product; a hosted relayer that submits owner signatures and
  watches grants is the service.

## Deployments (Aevum testnet, chain 44005)

Deployed and run on 2026-12-08. The same data feeds the [dashboard](https://mendematthias.github.io/qid-aevum-agent-limits/) (`docs/deployments.json`).

Source code of all three contracts is verified on the QDay explorer (solc 0.8.28, via-IR, 1000 runs).

| Contract | Address |
|---|---|
| `MLDSAKeyStore` (ML-DSA verifier, owner key registered) | [`0x44f5597c0a0aa0d9a7636be97039948d03f76065`](https://explorer-test.qday.info/address/0x44f5597c0a0aa0d9a7636be97039948d03f76065) |
| `AgentSpendVault` | [`0x864376b349853a76b2b98662bb0caaa5120829f7`](https://explorer-test.qday.info/address/0x864376b349853a76b2b98662bb0caaa5120829f7) |
| `MLDSAPrecompileShim` | [`0x57f903be6f3f8515271033a59d78d199c2f8b027`](https://explorer-test.qday.info/address/0x57f903be6f3f8515271033a59d78d199c2f8b027) |
| tUSD8 (QDay test stablecoin) | [`0x456569838f1d43009A91ebA4263147Afd7233483`](https://explorer-test.qday.info/address/0x456569838f1d43009A91ebA4263147Afd7233483) |
| Agent session key | [`0xA2F21Ce7650D0703E5fD166fD680a3Fec02f4527`](https://explorer-test.qday.info/address/0xA2F21Ce7650D0703E5fD166fD680a3Fec02f4527) |
| Paid API payee | [`0xF79A0c5e84Cecb2D24d7da312C176A806302Bd3c`](https://explorer-test.qday.info/address/0xF79A0c5e84Cecb2D24d7da312C176A806302Bd3c) |

Owner key: ML-DSA-44, keyId `0x8a05f6762eb803d09bbfd231280be24a67820799269382747bff664643b4c42d`, derived with qID `deriveAuthKey(masterSeed, { index: 44005 })`.

### Demo run

| Step | Result | Gas | Transaction |
|---|---|---|---|
| activate grant (ML-DSA-44 verified on-chain) | success | 5.21M | [0xf329cb42…](https://explorer-test.qday.info/tx/0xf329cb428b3bd6a12aef6153d15a27c3fa18f33a59d11832dc19e26d415cdd65) |
| PASS: agent pays 1 tUSD8 for the forecast | success | 0.10M | [0x1b72e1d5…](https://explorer-test.qday.info/tx/0x1b72e1d569f060fdd8f0affda3cda09ae9d9c6e162fac57ea3f3e7806f9ad352) |
| OVER LIMIT: 1.5 tUSD8 with 1 left, refused | refused: `ExceedsLimit(1500000, 1000000)` | 0.03M | [0xc3fd9be7…](https://explorer-test.qday.info/tx/0xc3fd9be7b3dc2b15454280f2f7873c972b117e6727a57f3323cf44918b9a00fa) |
| FORGED: edited limit + reused signature, refused | refused: `BadPQSignature()` | 5.10M | [0x317b853b…](https://explorer-test.qday.info/tx/0x317b853bdcad0c1e968dabcd71aaa931674f29f232e037015c7ffdbeb7fad59e) |
| REVOKE: owner revokes (ML-DSA-44 verified on-chain) | success | 4.99M | [0x7a6b39ec…](https://explorer-test.qday.info/tx/0x7a6b39ecc8128d37682b1e8def5688c8b8ac92858446bc242ba522d0d164f1b3) |
| after revoke: agent payment refused | refused: `GrantIsRevoked()` | 0.03M | [0xc2986a74…](https://explorer-test.qday.info/tx/0xc2986a7466b7ae6207d3257a4adc0421881d159195c3e70e5f8fd467934e7308) |
| same grant signature through `MLDSAPrecompileShim` (stateless, QDay precompile format) | valid = true | eth_call | no transaction |

### Setup

| Step | Gas | Transaction |
|---|---|---|
| deploy MLDSAKeyStore | 2.48M | [0x8959ce12…](https://explorer-test.qday.info/tx/0x8959ce12ab547d259d6b8300996706f4ce0a0c30ecc9f20c67277b134a74f4b6) |
| registerKey | 0.40M | [0xcc1a9217…](https://explorer-test.qday.info/tx/0xcc1a921715fccd85ce4d3dc6c1f49bfce8880e3c3d39a062d1b555e782d34480) |
| expandRow 0 | 3.91M | [0x56fde221…](https://explorer-test.qday.info/tx/0x56fde22151d19b4dc70a4acfcdce1d5c7a5a06994b6d591c5bc423bf42980051) |
| expandRow 1 | 3.91M | [0xffbb6be8…](https://explorer-test.qday.info/tx/0xffbb6be8fecb73e64be6b3ce3b2394ee44a273386dfd365fe2b384d38088649c) |
| expandRow 2 | 3.91M | [0x62750711…](https://explorer-test.qday.info/tx/0x62750711bf93900d9519b392613cefc9ca1bf3979abac469a86bc0f2f29b18c0) |
| expandRow 3 | 5.10M | [0x8a59ca69…](https://explorer-test.qday.info/tx/0x8a59ca69e3b4e4ff0a22d6dcf2a8616cdaecb47b020f843141692e9792e97da8) |
| deploy AgentSpendVault | 1.07M | [0x99c609d6…](https://explorer-test.qday.info/tx/0x99c609d62f7dc26b1c10ba749554f21a65a08beaf49b7cfb11b5aac4dbd3e4ba) |
| deploy MLDSAPrecompileShim | 1.87M | [0x7ef29812…](https://explorer-test.qday.info/tx/0x7ef2981217c10921dfa31c6657042ba2246e4c58559738985a8c0bff0b17bb2b) |
| gas for agent | 0.02M | [0x1d5e8e7d…](https://explorer-test.qday.info/tx/0x1d5e8e7d67fd0f08483c0ed84886d036a494d229d6871d817763093fe52aea8b) |
| fund vault | 0.06M | [0x04a7f399…](https://explorer-test.qday.info/tx/0x04a7f3991b15eff9abf56c03a06e150af3bad5541e9dfd856bbcc8d44bedc32d) |

## Built during the challenge

All code in this repository was written between 8 and 11 December 2026, inside the challenge
window. Third-party code is used only as libraries; see [NOTICE](NOTICE).

## License

MIT, see [LICENSE](LICENSE).
