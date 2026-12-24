# Batch publication and decentralized fetching

Status: implemented and verified. Full-batch publication is now the TypeScript transport default; receipt recovery passes with an empty reader store. Legacy commitment-only publication remains available explicitly.

## Requirements

- Chat payloads remain entirely on Ethereum. No iroh, IPFS, content-addressed, relay, or sidecar fallback is required for recovery.
- Any full node with an Ethereum RPC can independently recover every batch.
- A fetched batch is verified against the on-chain commitment before it is read.
- Calldata is canonical and versioned so a Rust native node and the TypeScript client agree byte-for-byte.
- Membership/key authorization is separate from optional session entitlement. No payment is required per message; ordinary gas still applies.

## Canonical publication

Add a new versioned registry call alongside the existing commitment-only call:

```solidity
struct WireEntry {
    uint256 messageIndex;
    bytes32 keyHash;
    address account;
    bytes ciphertext;
}

function commitFullBatch(
    uint32 version,
    bytes32 groupId,
    uint64 expectedEpoch,
    bytes32 membershipRoot,
    uint64 nonce,
    uint8 kind,
    WireEntry[] calldata entries,
    address author,
    bytes32 callerKeyHash
) external returns (uint64 committedNonce);
```


The registry recomputes the commitment from the canonical header and sorted entries, enforces group/epoch/membership authorization, and rejects nonce/root mismatch, unknown versions, and noncanonical entry order. It stores only the commitment and emits the existing batch event. The entire batch is still present in transaction input, so receipt calldata alone is sufficient for recovery. There is no independently supplied commitment to mismatch.

The old commitment-only method remains available for reference-only publication. It does not provide self-contained history and must not be advertised as doing so.

## Retrieval

1. Scan `BatchCommitted(groupId, epoch, nonce)` logs for the requested range.
2. Fetch each transaction by hash and decode its input with the versioned full-batch ABI.
3. Check group id, nonce, epoch, kind, entry ordering, and recomputed commitment against the stored `BatchCommit`.
4. Cache decoded batches by `(chainId, registry, groupId, nonce)` after finality. Reorg handling invalidates the affected block range, not just a wall-clock TTL.
5. Open only entries addressed to the reader's key hash. Control batches (`kind=1`) are consumed by group-key collection, not returned as chat messages.

A read-only Ethereum node needs no extra service. An indexer is an optional acceleration cache, never a trust requirement.

## Cost and limits

Calldata is the dominant cost. ML-KEM-768 costs 1,088 bytes of KEM ciphertext per recipient per message plus symmetric payload and envelope overhead. FrodoKEM-1344 costs 21,696 bytes per recipient per message and is intentionally a conservative compatibility option, not a cheap default for large groups. Gas and transaction-size limits must be measured before choosing it for a chat stress test.

The batch is atomic: one unusable recipient key fails the entire send. A deployment may choose smaller batches to bound calldata/gas, but must never silently narrow recipients.

## Session entitlement

The transport accepts an optional authorization adapter for reusable chat session grants. It does not implement payment, per-message charging, or gate caching. Corelay owns the entitlement contract and cache/reorg/expiry rules; media and chat policies remain independent.
