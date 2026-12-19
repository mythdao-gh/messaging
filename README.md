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
pnpm run build && pnpm test     # 40 tests, ~3s
pnpm run test:unit              # pure-Node suites, no Anvil
pnpm run test:onchain           # Anvil-backed suites
pnpm run test:forge             # GroupRegistry.sol
pnpm run vectors                # regenerate vectors/conformance.json
```

### Test speed

The Anvil-backed suites are the only slow part, and `node --test` runs test
*files* in parallel by default. Two things make that safe and fast:

- **Polling, not sleeping.** `JsonRpcProvider` gets `pollingInterval: 50` — the
  default 4s poll made each receipt wait a full cycle and dominated runtime
  (34s → 1.8s for one file).
- **No fixed ports.** Each Anvil suite picks a random port in its own range, so
  parallel files never collide, and each registers an explicit `after` teardown —
  the spawned child keeps the event loop alive, so the file would otherwise hang
  until the runner's timeout.

A transport is conformant when `runConformance` passes against it. The reference
is `tests/support/in-memory-transport.mjs`, which models the on-chain semantics
and exists so the suite has a known-good oracle.

## Batching (M-3)

One transaction carries a whole send *batch*. `sendBatch(id, [a, b, c])` seals
three messages to every member and commits them once, so the fixed costs —
witness hashing, the commitment, one transaction, one storage write — are paid
once instead of per message. Measured on Anvil with a 1-member group:

| | total gas | gas / message |
|---|---|---|
| 8 separate sends (8 txs) | 1,415,676 | 176,959 |
| 8 messages, 1 batch | 159,547 | 19,943 |

That is **88.7% less gas** per message, and the gap widens with message count.

The batch is atomic: every message must be sealed to every member exactly once,
checked by `batchShapeErrors` before anything is signed. A batch that reached
only some members would still commit and would silently deliver to fewer people
than the member set says — a confidentiality bug, so the whole batch is refused
rather than narrowed. Entries carry a `messageIndex` inside the commitment, so a
reader reassembles separate sends in the order the author made them.

## Recipient keys are re-read at send time

A group stores *which* keys it speaks to (`KeyRegistry` key hashes), and the
registry is permissionless — nothing verified a key when it was published, and
nothing stops it being revoked or superseded afterwards. So the transport does
not seal to stored key material. `resolveBatch` reads each member's current key
from the registry and refuses the batch if any key is missing, revoked, the
wrong size for its kind, or of a kind the group did not declare. Failures are
reported for every bad recipient at once, and the whole batch is refused —
`RecipientResolutionError` carries the per-member reasons.

This is also the seam K-1 plugs into: `resolveBatch` is a single function of the
member set and the registry, which is the shape a validation proof can attest to.

## Status

- **M-1 — done.** Interface, decisions, vectors, conformance suite.
- **M-2 — done.** `OnChainTransport` + `GroupRegistry.sol`; the conformance suite
  runs green against it on Anvil.
- **M-3 — done.** Batched sends, atomic shape rejection, send-time key re-read.
- `GroupId` is an id, never a contract address; the on-chain transport targets
  one group registry keyed by it (plan §3.1).