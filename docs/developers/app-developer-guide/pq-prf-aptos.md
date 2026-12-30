# Post-Quantum PRF for Aptos Apps

This guide is for app developers. It explains what the ACE network gives your app, how to write the Move view that decides who gets it, and how to call the network from TypeScript. You do not need to know the cryptography behind it.

A complete app to copy from: [`examples/private-notes-aptos`](../../../examples/private-notes-aptos) (a per-account encryption key).

## 1. What your app gets

You ask the network for a value for a **label** (any bytes your app chooses). The network answers with 32 bytes that:

- **are always the same** for the same ACE secret, your app contract (the Move module with your view, [§3](#3-write-the-view)) and the label, whoever asks and whenever;
- **look random** and cannot be guessed or computed by anyone who is not given them, including people who know every other label's value;
- **are released only when your app contract says so**: every node asks your Move view whether to answer the request.

No one holds the secret the values come from. Each node of the network's committee holds a share of it, and a value needs answers from enough nodes. The client checks the answers and refuses to output a value if too many nodes misbehave. The scheme is designed to stay secure against attackers with quantum computers.

Typical uses:

- **An encryption key per user or per object.** Use the value as a key (or derive keys from it), encrypt with it, and get it back later from any device.
- **Gated secrets.** Pay-to-decrypt, time locks, allowlists: the view decides when the value for a label is released.
- **Deterministic, unpredictable values**, such as per-object identifiers that only authorized users can compute.

What the network does not do:

- **It does not know your users.** ACE does not check who asks. Your view is the only access control.
- **It does not encrypt your data.** You get a value; what you do with it is up to your app.
- **It does not hide the label from the nodes.** Every node that serves a request sees the label and the proof. Do not put secrets in either.

## 2. How a request works

1. The client opens a **derivation session**. The session makes a fresh **response key**: the nodes encrypt their answers to it, so only this client can read them.
2. Your app builds a **proof** for the request: whatever your view needs to say yes, for example a user's signature. **The proof must cover the session's response key** ([§4](#4-bind-the-response-key)).
3. The client sends `(label, response key, proof)` to every node of the committee, encrypted to each node's key.
4. Each node calls your view `on_ace_prf_request(label, response_enc_key, proof)` on chain. On `true` it answers with its part of the value, encrypted to the response key. On anything else it answers HTTP 403.
5. The client combines the parts into the 32-byte value. It outputs a value only if enough nodes agree on it.

## 3. Write the view

Your app contract is a Move module with this view, published at the address your app uses:

```move
#[view]
public fun on_ace_prf_request(label: vector<u8>, response_enc_key: vector<u8>, proof: vector<u8>): bool
```

- **The node serves the request only if the view returns exactly `true`.** `false`, an abort, or a failed call all mean no.
- **It is a view.** It can read any on-chain state (balances, ownership, time, your own tables), but it cannot change state, so it cannot mark a proof as used. It does not know who sent the request: only what the proof shows.
- **Every node calls it for every request**, through its own fullnode. Keep it cheap: the client waits at most 8 seconds for each node's answer, view call included.
- **Prefer `false` to aborting** on bad input: check lengths before you parse. An abort is also a no, but `false` is clearer when you test the view.

The arguments:

| Argument | What it is |
|---|---|
| `label` | The label the client asked for, as is |
| `response_enc_key` | The session's response key, 1219 bytes. Treat it as opaque bytes that your proof must cover |
| `proof` | Whatever your app's client sent. ACE does not parse it. The whole request is limited to 1 MiB of hex |

The value depends on the app contract's chain id, module address and module name (the SDK's `contractId`). Upgrading the module at the same address keeps every value. Publishing it at another address gives new values.

## 4. Bind the response key

**Your view must refuse a proof unless the proof covers `response_enc_key`.**

Every node sees the proof of every request it serves. Suppose your view accepted Alice's signature over the label alone. A node that served Alice's request could send the same label and proof to the other nodes, with a response key of its own. The view would say yes on every node, the nodes would encrypt their answers to that node's key, and the node would learn Alice's value. ACE cannot tell this request from Alice's: it is well formed and your view says yes.

When the proof covers the response key, the copied proof fails with any other key. Ways to do it:

- **A signature over the label and the response key** by a key your view can check, for example the user's account key ([`examples/private-notes-aptos`](../../../examples/private-notes-aptos)) or a key the app stores per label ([`scenarios/prf-label-keys`](../../../scenarios/prf-label-keys)).
- **A zero-knowledge proof** that takes the response key (or its hash) as a public input.

Also put in what is signed a fixed tag naming your app and your module's address, so that a signature made for your app cannot be taken for a signature on something else, or for another app.

The TypeScript SDK gives you the exact bytes: `session.getResponseEncKey()` returns the same 1219 bytes your view receives.

## 5. Choose labels

The value depends only on the ACE secret, your app contract and the label. Everyone your view lets through for a label gets **the same value**. So the label is where your app separates users and objects:

- **One value per user:** put the user's address in the label, and have the view check that the proof comes from that address. [`examples/private-notes-aptos`](../../../examples/private-notes-aptos) uses `"private-notes/v1/" ‖ address`.
- **One value per object:** put the object's id in the label, and have the view check that the requester may see that object (owns a ticket, paid, is on the list).
- **Give labels a fixed layout** that cannot be read two ways: a prefix with a version, then fixed-length fields (an address is always 32 bytes) or BCS-encoded fields. Have the view refuse anything else.
- **A new key means a new label.** The value for a label never changes, so to rotate a key, move to a new label (for example `v2` in the prefix) and re-encrypt.

## 6. Call it from TypeScript

The client is `ACE.PQPRF_Aptos` in `@aptos-labs/ace-sdk` (`ts-sdk/` in this repository; inside the repository's pnpm workspace, depend on it as `"@aptos-labs/ace-sdk": "workspace:*"`, as the example does). It needs Node.js 22 or later, is ESM-only and works with `@aptos-labs/ts-sdk` 8.

You need from the network's operators:

- the **fullnode URL** of the chain the ACE network runs on, and the network's **core address**;
- the **keypair id** of a post-quantum PRF secret. `ace network-status` lists the network's secrets; a PQ PRF secret is shown as `Pilvi dPRF (post-quantum threshold PRF)`.

```typescript
import { AccountAddress } from "@aptos-labs/ts-sdk";
import * as ACE from "@aptos-labs/ace-sdk";

const aceDeployment = new ACE.AceDeployment({
  apiEndpoint: "https://<fullnode>/v1",                 // the chain the ACE network runs on
  contractAddr: AccountAddress.fromString("0x<core>"),  // the network's core address
});
const keypairId = AccountAddress.fromString("0x<pq-prf-secret>");
const contractId = ACE.ContractID.newAptos({ chainId, moduleAddr: appAddress, moduleName: "my_app" }); // your app contract

const session = await ACE.PQPRF_Aptos.DerivationSession.create({ aceDeployment, keypairId, contractId, label });
const proof = await buildProof(label, session.getResponseEncKey()); // your app's proof, covering the response key
const value = await session.derive(proof);                          // 32 bytes
```

Or in one call, with a function that builds the proof from the response key:

```typescript
const value = await ACE.PQPRF_Aptos.derive({
  aceDeployment, keypairId, chainId, moduleAddr: appAddress, moduleName: "my_app", label,
  prove: (responseEncKey) => buildProof(label, responseEncKey),
});
```

- **One response key per session.** A proof works only with the session it was made for. Calling `derive` again on the same session with the same proof works; a new session needs a new proof.
- `create` also takes `fetch`, a replacement for the global `fetch` used for the requests to the nodes (a proxy, tests).
- Each `derive` reads the network's current state, so it follows committee changes by itself. Each node has 8 seconds to answer.
- The SDK prints nothing. When a `derive` fails, its error says what each node did (section 7).

## 7. Errors

`derive` either returns the value or throws. It never returns a value that fewer than the required number of nodes agree on.

| Error message contains | Meaning | What to do |
|---|---|---|
| `the current epoch has no epoch change (no post-quantum secret yet)` | The network has no post-quantum secret yet | Ask the operators; the committee creates secrets by proposal |
| `<id> is not a secret of the current epoch` | Wrong keypair id, or the committee dropped that secret | Check `ace network-status` |
| `<id> is not a post-quantum PRF secret` | The secret exists but is for another use | Use a PQ PRF secret |
| `refusing to output a value` | Not enough nodes gave a usable answer. The message says what each node did | See below |

A `refusing to output a value` error looks like this (addresses shortened):

```
ACE.PQPRF_Aptos.DerivationSession.derive: only 1 valid response, need 3 (n=4, t=2, f=1); refusing to output a value
  0x0eb8…c9bb (http://127.0.0.1:19000): HTTP 403 Forbidden
  0x27b5…ec74 (http://127.0.0.1:19002): network error: fetch failed (connect ECONNREFUSED 127.0.0.1:19002)
  0xa978…cf2e (http://127.0.0.1:19004): no response within 8 s
  0x6e38…8433 (http://127.0.0.1:19006): partial received
```

The first line says why: `only <k> valid responses, need <t + f>`, or `no <t + f> of <k> valid responses agree on every <t>-subset` when enough nodes answered but some answers were wrong (the client refuses rather than risk a wrong value). Then one line per node of the committee: its address, its endpoint and what it did.

| What the node did | Meaning |
|---|---|
| `partial received` | The node gave a valid answer |
| `HTTP 403` | Your view did not return `true` for this request. If every node says 403, the request is refused: check the label, the proof and that the proof covers this session's response key |
| `HTTP 404` | The node holds no share of this secret right now: it just joined and has not stored its share yet, or it lost it and sits out until the next epoch change. Its reason follows the status. Others cover for it |
| `HTTP 503` | The node has no key for this epoch yet, typically for a few seconds after an epoch change. Retry |
| `HTTP 429` | The node is busy. Retry later |
| `HTTP 400` | The node could not read the request: usually an SDK that does not match the network |
| `not registered with the current epoch change` | The committee view lists the node without a key or endpoint |
| `network error: …` | The node is unreachable; the cause follows (connection refused, DNS, TLS) |
| `no response within 8 s` | The node did not answer in time |
| `response is not a ciphertext`, `response does not decrypt for this request`, `partial slot …`, `pilvi: …` | The node answered, but the answer is unusable: a faulty node, or one that does not match the SDK. Others cover for it |

A request needs answers from `t + f` nodes (`f = ⌊(n−1)/3⌋`, `t = f + 1` for a committee of `n`): for 4 nodes, 3; for 7 nodes, 5. Up to `f` nodes can be down, slow or wrong.

## 8. Values across epochs and ACE contract switches

The network changes over time: the committee changes at epoch changes, and the committee can switch the network to a new ACE contract (the protocol packages the network runs). **Your values do not change.** The committee reshares each secret it keeps to the next committee, and a value depends only on the secret, your app contract and the label, not on who holds the shares. A switch to a new ACE contract keeps the secrets.

What does change a value:

- **Another secret.** Each secret gives different values. If the committee drops a secret, no one can get its values any more, so make sure the network you use keeps the secret your data depends on.
- **Another app contract** (chain id, module address or module name).
- **Another label.**

Around an epoch change a few nodes may answer 404 or 503 for a short time; the others cover for them, and a retry after a few seconds succeeds.

## Reference

- Byte layouts of requests and responses: [`../../auditor/wire-formats.md`](../../auditor/wire-formats.md) §3.
- The request flow, step by step: [`../../auditor/protocols.md`](../../auditor/protocols.md) §7.
- What the network assumes and protects against: [`../../auditor/trust-model.md`](../../auditor/trust-model.md).
