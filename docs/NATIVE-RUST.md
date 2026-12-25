# Native Rust integration

Status: **native on-chain chat implemented**. Rust nodes can create groups, exchange encrypted messages, rotate membership, and recover full history from Ethereum receipts without TypeScript, a sidecar, or a shared writer store.

## Crates

- `rust/myth-messaging`: canonical batch codec, validation, group-key derivation, and optional KEM envelopes (ML-KEM-768 and FrodoKEM-1344-SHAKE). The ZK-facing batch functions and public statement are unchanged.
- `rust/myth-messaging-ethereum`: Alloy registry client, receipt recovery, native transport, and local stores.

Enable `crypto` on `myth-messaging` for KEM encryption. The base codec remains independent of crypto dependencies.

## Native flow

`OnChainTransport` provides `create`, `add_member`, `remove_member`, `rotate_group_key`, `collect_group_key`, `send`, `send_batch`, `receive`, and `describe`. `GroupRegistryClient` supplies typed registry reads and full-batch writes. `MessagingStore` abstracts local persistence; `MemoryStore` and atomic `FileStore` are provided.

Every write uses `commitFullBatch`. The legacy commitment-only call is not a Corelay history source. Every read locates the canonical `BatchCommitted` log, fetches transaction input, decodes the batch, and verifies its commitment against `commitOf`.

The RPC lookup explicitly queries from block zero through the current block. This avoids relying on latest-only history behavior. A bounded retry covers temporary provider propagation gaps. Cached batches retain their source transaction hash and are revalidated before use.

## Cryptography and state

The cipher uses KEM -> HKDF-SHA256 -> XChaCha20-Poly1305 with the existing authenticated ABI envelope. Two KEMs are implemented:

- ML-KEM-768: 1,184-byte public keys, 1,088-byte KEM ciphertexts. Cheap default.
- FrodoKEM-1344-SHAKE: 21,520-byte public keys, 21,696-byte KEM ciphertexts, 43,088-byte expanded secret keys. Budget calldata accordingly; the Rust typed API also accepts the 112-byte generation seed (`s || seedSE || z`), which re-expands on open.

The combined `KemCipher` dispatches on the envelope's authenticated kindId, so one reader opens mixed ML-KEM/FrodoKEM batches transparently. Cross-language verification runs in both directions: `vectors/native-cipher.json` and `vectors/native-cipher-frodo.json` pin TypeScript-to-Rust decryption, and the fixture binaries (`emit-frodo-envelope`, `emit-frodo-encapsulation`, `emit-frodo-decapsulation`) plus `scripts/verify-frodo-cross-language.mjs` prove Rust-to-TypeScript decryption and KEM-level shared-secret equality. Tampered envelopes fail closed.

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

## Send-time recipient resolution

`OnChainTransport::seal_batch` re-reads every recipient key at send time through the `KeyRegistryReader` trait (`with_key_registry`). The default reader resolves member records from GroupRegistry; the resolver validates kind-specific key lengths (ML-KEM 1184, FrodoKEM 21520, unknown kinds unconstrained at non-zero length) and fails the whole batch atomically when any member's key is missing, invalid, or no longer matches the member set. Every failure is reported at once; a batch is never sealed to a subset of the member set. Without a reader, the transport falls back to the member set's captured material with the same strict validation.

## Current limits

- Gate policy and session-entitlement adapters are Corelay responsibilities (implemented there in `src/gate.rs`; upstream stays transport-only).
- Finality depth is configurable through `GroupRegistryClient::with_confirmations`; production reorg stress tests remain necessary.
- On-chain verification and K-2 sender anonymity are separate ZK work, not part of this transport.
- FrodoKEM-1344 is not post-quantum-forward-secure either; the no-forward-secrecy caveat applies to both KEMs equally.
