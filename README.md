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

## Group-key distribution (M-4)

The Ethereum transport carries its own group key, so a group works without MLS
on the other side. One fact drives the design: **the key is secret**, so the
chain cannot store it. The chain stores a *commitment* per epoch, and the key
itself is distributed the same way a message is — sealed per member under each
member's `KeyRegistry` key, in a batched envelope.

- `deriveGroupKey(groupId, epoch, seed)` derives a key; `groupKeyCommitment(key)`
  is all the chain sees. A reader checks the key it unsealed against the
  commitment: a mismatch means it missed a rotation.
- **A membership change must rotate the key.** A removed member still holds the
  previous one, so a change that kept it would let them read everything sent
  afterwards. `GroupRegistry.setMembership` refuses that
  (`KeyRequiredOnMembershipChange`), and the transport rotates by construction.
  `rotateGroupKey` covers the other case — rotating without changing membership.
- `collectGroupKey(groupId, epoch)` finds the sealed copy addressed to a member
  and verifies it against the chain. A member that missed epochs collects the
  ones it lacks.
- A group key travels through the same batch path as a message but is marked
  `kind: "group-key"` **inside the commitment**, and `receive` skips control
  batches. Without that the inbox would grow a phantom entry on every rotation.

This is `SenderKey`-shaped, not a ratchet: no forward secrecy within an epoch and
no post-compromise security. Rotating on every membership change bounds the
damage to "a removed member can read what was sent before they left". A
deployment that needs more uses the MLS transport.

## The MLS transport (M-5)

`MlsTransport` is a thin adapter over [ts-mls](https://github.com/LukaJCB/ts-mls)
(RFC 9420), behind the same `MessagingTransport` interface. `ts-mls` is an
**optional peer dependency**: install it (plus `@noble/hashes`, `@noble/curves`,
`@noble/ciphers`) to use this transport; the on-chain transport does not need it.

```ts
const transport = new MlsTransport({ client, relay });
await transport.publishKeyPackage();
```

MLS is a **per-client state machine**, not an authority. That is the opposite of
the on-chain transport, and it produces differences that are properties rather
than gaps. The conformance suite runs on both, so each of these is pinned by a
test rather than asserted in prose:

- **Joining is explicit.** An Add commit produces a Welcome, which MLS requires
  to be delivered directly; it carries the ratchet tree as the `ratchet_tree`
  extension so it is joinable on its own. `joinFromWelcome` ingests it. The
  Welcome also records the log position the member joined at, so it skips the
  commits that built its epoch (replaying one is "epoch too old") but reads
  everything posted after.
- **Members publish key packages.** An Add names the *recipient's own* package;
  generating one for someone else yields a Welcome nobody can open. This is MLS's
  equivalent of sealing to the wrong recipient.
- **An epoch is the transport's own counter.** MLS runs one commit per member, so
  a group is not at epoch 0 after creation. The suite asserts monotonicity, not
  absolute numbers.
- **A client reads only for itself.** The state that decrypts a member's messages
  never leaves that client, so reading as someone else is a caller error.
- **A sender cannot re-decrypt its own ciphertext** — its ratchet has already
  advanced. The transport keeps the plaintexts it sent so the sender can still
  read them, and keeps read history so history stays readable on a second read
  (the on-chain transport is idempotent; the suite requires it of both).
- **Removal removes future access, not past access.** A removed member cannot
  decrypt what follows, and `receive` returns its history rather than throwing.

## The `myth-msg` CLI (M-6)

A minimal CLI that lists groups and reads them through either transport, built
once against the shared interface. Configured through env vars so it composes
with a dev Anvil in one line:

```sh
MYTH_ACCOUNT=0x… MYTH_REGISTRY=0x… MYTH_KEY=0x… \
  node dist/cli-main.js list
node dist/cli-main.js create
node dist/cli-main.js send <groupId> hello
node dist/cli-main.js read <groupId>
```

A CLI is a fresh process per invocation, and both transports are client-stateful,
so its working set is a small JSON file (`MYTH_STATE`, mode 0600 — it holds key
material). Posted batches are persisted between invocations so `read` can verify
reconstructed calldata against the stored commitment without an indexer.

Two honest limits, stated rather than hidden:

- **The default cipher is `pass-through`.** The transport never encrypts — it is
  handed already-sealed payloads — so a tool needs a cipher. The default means
  messages are readable on chain, and every command that could imply
  confidentiality prints that warning.
- **MLS groups are listed but not read.** An MLS client cannot be rebuilt from a
  JSON file: its state is a ratchet tree, and persisting that (encrypted at rest?
  derived from a seed?) is a real design decision this minimal tool should not
  make for you.

## Status

- **M-1 — done.** Interface, decisions, vectors, conformance suite.
- **M-2 — done.** `OnChainTransport` + `GroupRegistry.sol`; the conformance suite
  runs green against it on Anvil.
- **M-3 — done.** Batched sends, atomic shape rejection, send-time key re-read.
- **M-4 — done.** On-chain group-key distribution, mandatory rotation on
  membership change, collect-and-verify for missed epochs.
- **M-5 — done.** `MlsTransport` over `ts-mls`; the shared conformance suite runs
  green on both transports.
- **M-6 — done.** `myth-msg` CLI; on-chain create/send/describe/read round-trips
  end to end across separate processes against Anvil.
- `GroupId` is an id, never a contract address; the on-chain transport targets
  one group registry keyed by it (plan §3.1).
## Native Rust and Ziren

`rust/myth-messaging` contains the native batch codec and pure validation predicates, with byte-for-byte TypeScript reference vectors. The K-1 Ziren guest reuses that core; its host harness is `rust/myth-messaging-ziren-host`.

With the official Ziren toolchain installed (`~/.zkm-toolchain/env`), run:

```sh
cargo test --manifest-path rust/Cargo.toml
cargo run --release --manifest-path rust/myth-messaging-ziren-host/Cargo.toml
ZIREN_PROVE=1 cargo run --release --manifest-path rust/myth-messaging-ziren-host/Cargo.toml
```

The last command generates and natively verifies a K-1 proof. See `docs/NATIVE-RUST.md`, `docs/BATCH-FETCH.md`, and `docs/ZIREN-K-SERIES.md` for integration boundaries and remaining work.
