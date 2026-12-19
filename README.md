# @mythdao/messaging

One group-messaging interface, two transports. This package is **M-1** of
[`PLAN-private-messaging.md`](../../PLAN-private-messaging.md): the interface,
the pure decision functions, and the shared conformance suite — no transport
implementations yet.

| Piece | What it is |
| --- | --- |
| `types.ts` | `MessagingTransport` — create/add/remove/send/receive/describe. Nothing in it mentions trees, ratchets, epochs-as-blocks, or a chain. |
| `keys.ts` | The pure decision functions: `validateMemberKey`, `validateBatch`, `isAuthorizedSender`, `senderProofInputs`. |
| `batch.ts` | Canonical batch encoding: `membershipRoot`, `memberKeyHash`, `batchCommitment`, `sealBatch`. |
| `conformance.ts` | `runConformance(hooks, it)` — the suite every transport must pass, with the runner injected. |
| `vectors/conformance.json` | Emitted by `pnpm run vectors`; pins the encoding, not a transport. |

## Why the decisions are separate pure functions

Validation and authorship are deliberately pure: no I/O, no clock, no state, and
no injected context or provider. That is a design requirement from the plan
(§3.2b), not a style choice — **K-1 and K-2 replace each of these with a proof
about the same public inputs**, so a decision that read the chain or branched on
`msg.sender` could not be expressed as a circuit. `tests/library.test.mjs`
asserts structurally that `keys.ts` stays free of RPC/clock/env access.

## Key validation rules

- A kind with a **known length rule** is validated strictly; a wrong length
  **fails the whole batch** (plan §3.2a — a silently narrowed batch is a
  confidentiality bug, not a convenience).
- A kind with **no known rule** is accepted at any non-empty length. The registry
  is permissionless by design, and a newly autoresearched kind must be usable
  before anyone has written a length rule for it.

## Running

```sh
pnpm run build && pnpm test     # 25 tests
pnpm run vectors                # regenerate vectors/conformance.json
```

A transport is conformant when `runConformance` passes against it. The reference
is `tests/support/in-memory-transport.mjs`, which models the on-chain semantics
and exists so the suite has a known-good oracle.

## Status

- **M-1 — done.** Interface, decisions, vectors, conformance suite.
- **M-2 — next.** The on-chain transport, one-to-one, over `contract-api`.
- `GroupId` is an id, never a contract address; the on-chain transport targets
  one group registry keyed by it (plan §3.1).