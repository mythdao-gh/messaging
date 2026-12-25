# Native Rust integration

Status: **native on-chain chat implemented**. Rust nodes can create groups, exchange encrypted messages, rotate membership, and recover full history from Ethereum receipts without TypeScript, a sidecar, or a shared writer store.

## Crates

- `rust/myth-messaging`: canonical batch codec, validation, group-key derivation, and optional ML-KEM-768 envelopes. The ZK-facing batch functions and public statement are unchanged.
- `rust/myth-messaging-ethereum`: Alloy registry client, receipt recovery, native transport, and local stores.

Enable `crypto` on `myth-messaging` for KEM encryption. The base codec remains independent of crypto dependencies.

## Native flow

`OnChainTransport` provides `create`, `add_member`, `remove_member`, `rotate_group_key`, `collect_group_key`, `send`, `send_batch`, `receive`, and `describe`. `GroupRegistryClient` supplies typed registry reads and full-batch writes. `MessagingStore` abstracts local persistence; `MemoryStore` and atomic `FileStore` are provided.

Every write uses `commitFullBatch`. The legacy commitment-only call is not a Corelay history source. Every read locates the canonical `BatchCommitted` log, fetches transaction input, decodes the batch, and verifies its commitment against `commitOf`.

The RPC lookup explicitly queries from block zero through the current block. This avoids relying on latest-only history behavior. A bounded retry covers temporary provider propagation gaps. Cached batches retain their source transaction hash and are revalidated before use.

## Cryptography and state

The cipher uses ML-KEM-768 -> HKDF-SHA256 -> XChaCha20-Poly1305 with the existing authenticated ABI envelope. `vectors/native-cipher.json` verifies TypeScript-to-Rust decryption; the fixture binary verifies Rust-to-TypeScript decryption. Tampered envelopes fail closed.

Group keys derive from local per-epoch seeds using the existing labels. Membership changes rotate keys by construction. Removed members cannot send or collect subsequent keys, but retain previously decrypted history. This is not forward secrecy or post-compromise security.

`FileStore` writes JSON atomically with mode `0600` on Unix. It stores local secret keys, group seeds, verified batches, and cursors. Corrupt state fails closed. The file is a cache and key store, never an alternate history authority. Applications needing encrypted-at-rest state should implement `MessagingStore` with their own protected backend.

## Verification

```sh
cargo test --manifest-path rust/Cargo.toml --all-features
cargo clippy --manifest-path rust/Cargo.toml --all-features --all-targets -- -D warnings
forge build
ANVIL_TEST=1 cargo test --manifest-path rust/Cargo.toml -p myth-messaging-ethereum --test anvil
```

The Anvil tests deploy the actual registry and cover native encrypted publication, fresh receipt recovery, two-member chat, removal and key rotation, restart persistence, and control-batch filtering.

## Current limits

- ML-KEM-768 is implemented; FrodoKEM-1344 is not yet ported.
- The transport re-reads group member keys. A separate `KeyRegistryReader` implementation is still needed for registry supersession/revocation checks at send time.
- Gate policy and session-entitlement adapters remain Corelay responsibilities.
- Finality depth is configurable through `GroupRegistryClient::with_confirmations`; production reorg stress tests remain necessary.
- On-chain verification and K-2 sender anonymity are separate ZK work, not part of this transport.
