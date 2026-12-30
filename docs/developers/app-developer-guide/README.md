# App Developer Guide

A network deployed from this repository serves a post-quantum PRF to Aptos apps: an app's Move view decides who gets the value for a label, and the TypeScript SDK (`ACE.PQPRF_Aptos`) asks the network for it.

| Guide | Covers |
|-------|--------|
| [`pq-prf-aptos.md`](./pq-prf-aptos.md) | What the PRF gives an app; writing `on_ace_prf_request`; why and how the proof binds the response key; choosing labels, including one value per user; the SDK calls and their errors; outputs across epochs and ACE contract switches |

Example app: [`examples/private-notes-aptos`](../../../examples/private-notes-aptos).

Guides for the threshold-IBE and threshold-VRF flows that release-v5 networks serve are on the `release-v5` branch.
