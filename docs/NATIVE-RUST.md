# Native Rust integration

Status: **native core started**. `rust/myth-messaging` implements member hashes, membership roots, canonical batch commitments and fail-closed validation, with byte-for-byte TypeScript vectors. Ziren K-1 guest execution and native proof verification pass (`rust/myth-messaging-ziren-host`). The on-chain verifier route, full-batch calldata milestone, and K-2 sender proof remain open.

The native work belongs in two crates:

- `myth-messaging`: transport-independent types, exact batch codec, KEM cipher, key/batch/cursor stores, and the Ziren guest statement.
- `myth-messaging-ethereum`: Alloy RPC reads, GroupRegistry writes, and receipt-calldata recovery.

## Crate boundary

```rust
pub trait MessagingTransport {
    async fn create(&self, group: GroupId, members: &[Member]) -> Result<GroupState>;
    async fn add_member(&self, group: GroupId, member: &Member) -> Result<GroupState>;
    async fn remove_member(&self, group: GroupId, member: &Member) -> Result<GroupState>;
    async fn send(&self, group: GroupId, plaintext: &[u8]) -> Result<MessageId>;
    async fn send_batch(&self, group: GroupId, plaintexts: &[Vec<u8>]) -> Result<MessageId>;
    async fn receive(&self, group: GroupId, member: &Member, cursor: Cursor) -> Result<Vec<Vec<u8>>>;
    async fn describe(&self, group: GroupId) -> Result<GroupDescriptor>;
}

pub trait KeyRegistryReader {
    async fn recipient_keys(&self, account: Address, scope: B256) -> Result<Vec<RegistryKey>>;
}

pub trait BatchStore {
    async fn put(&self, group: GroupId, nonce: u64, batch: &WireBatch) -> Result<()>;
    async fn get(&self, group: GroupId, nonce: u64) -> Result<Option<WireBatch>>;
}
```

`KemCipher` owns only sealing/opening. A key store owns secret key persistence; neither the transport nor the chain receives private keys. The CLI and native node must use the same key-hash map and ciphertext envelope.

## Compatibility gate

The exact reference is `src/batch.ts`, `src/cipher.ts`, `src/groupkey.ts`, `contracts/GroupRegistry.sol`, and `vectors/conformance.json`.

A native implementation is compatible only when it reproduces those vectors byte-for-byte and passes the shared behavior suite. GroupId is a 32-byte keccak id, not a contract address. Member key hash is `keccak256(abi.encode(kindId,pubkey))`. Membership root is keccak over the sorted array of member leaf hashes, not pairwise Merkle hashing.

## Entitlement boundary

Payments are not part of GroupRegistry or KemCipher. An optional policy adapter may require a reusable session entitlement before a chat write. Media and chat gates are independent; ordinary transaction gas remains a transport concern. Corelay supplies entitlement verification, expiry/reorg invalidation, and its cache keyed by chain, contract, group, address, and epoch.

## Current gaps

- Full-batch calldata and receipt recovery are implemented: `commitFullBatch`, `encodeFullBatchCalldata`/`decodeFullBatchCalldata`, `createReceiptBatchFetcher`, and Rust `full_batch_calldata`. Cross-language vector: `vectors/full-batch-calldata.txt`.
- The Rust crate does not exist yet; no native compatibility is claimed.
- MLS persistence is not specified and the CLI does not read MLS groups.
- Membership/account authorship is public. K-1/K-2 proofs are the next track.
