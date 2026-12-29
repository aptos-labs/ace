# ACE Specification Documents

Audit-oriented technical specifications. These docs are versioned with the code; changes to the protocol or wire formats must update the relevant doc in the same PR.

| Document | Audience | Covers |
|----------|----------|--------|
| [`glossary.md`](./glossary.md) | All readers | Shared definitions of deployment terms, identifiers, roles, cryptographic objects, acronyms, parameters. **Hit an undefined term in any doc? Look here first.** |
| [`cryptography/`](./cryptography/) | Cryptographic auditor | PKE (X-Wing), KDF and HMAC, and pointers to the PQ VSS/PRF specification (`worker-components/pilvi/SPEC.md`). Start at [`cryptography/README.md`](./cryptography/README.md). |
| [`trust-model.md`](./trust-model.md) | Protocol auditor / security reviewer | Deployment model, actors, threat model, what each adversary class can/cannot do, non-goals |
| [`protocols.md`](./protocols.md) | Protocol auditor / implementer | Core and versions (handoff, activation, vetting, genesis), on-chain state machines (network, epoch_change, voting, PQ VSS/DKG/DKR), end-to-end PQ PRF request flow |
| [`wire-formats.md`](./wire-formats.md) | Auditor + cross-implementation reviewer | Byte-level BCS layouts for every type that crosses a chain or network boundary |

**Reading order for a fresh auditor:** trust-model → [`cryptography/`](./cryptography/) → protocols → wire-formats. Each doc cross-references the others where relevant.

**Source of truth.** When a doc and the code disagree, the code is authoritative; please file an issue. Citations in the docs are file paths (and function names) in this commit.

## Out of scope

- App-developer tutorials -> see [`../developers/app-developer-guide/`](../developers/app-developer-guide/) and [`../../examples/`](../../examples/).
- Operator runbooks -> see [`../operators/deployment.md`](../operators/deployment.md), [`../operators/state-store.md`](../operators/state-store.md), the [`../../README.md`](../../README.md) "Operator Guide" section, and `cli/`.
- API references → see `ts-sdk/src/` JSDoc comments and `cargo doc` for the worker crates.
