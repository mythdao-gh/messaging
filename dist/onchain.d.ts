import type { Address, Hex, ReadProvider, WriteSigner } from "@mythdao/contract-api";
import type { Cursor, GroupDescriptor, GroupId, GroupState, Member, MessageId, MessagingTransport } from "./types.js";
import { type BatchHeader } from "./batch.js";
import { type BatchKind, type SealedEntry } from "./keys.js";
import { type KeyRegistryReader } from "./recipients.js";
/** A serialized batch as it lives in calldata (plan §3.1). */
export interface WireBatch {
    header: BatchHeader;
    entries: SealedEntry[];
}
/** Encode a sealed batch for calldata. */
export declare function encodeWireBatch(batch: {
    header: BatchHeader;
    entries: readonly SealedEntry[];
}): Hex;
/** The versioned full-batch call, for independent receipt recovery. */
export declare function encodeFullBatchCalldata(batch: WireBatch, author: Address, callerKeyHash: Hex): Hex;
/** Reconstruct a batch from a full-batch transaction's input. */
export declare function decodeFullBatchCalldata(data: Hex): WireBatch;
/**
 * The minimal RPC surface needed for decentralized batch recovery.
 *
 * Kept structural because `@mythdao/contract-api`'s `ReadProvider` deliberately
 * covers calls and receipts, not log/transaction lookup. Any Ethereum JSON-RPC
 * provider with these two methods works; no indexer or messaging sidecar is
 * required.
 */
export interface ReceiptLogProvider {
    getLogs(filter: {
        address: Address;
        topics: (string | null)[];
        fromBlock?: number;
        toBlock?: number;
    }): Promise<{
        transactionHash: string;
    }[]>;
    getTransaction(hash: string): Promise<{
        data: Hex;
    } | null>;
}
/**
 * Recover full batches from Ethereum logs and transaction calldata.
 *
 * The returned batch is still checked against `commitOf` by `receive`. A log is
 * only a locator; transaction input supplies the actual ciphertext and header.
 */
export declare function createReceiptBatchFetcher(provider: ReceiptLogProvider, registry: Address): (groupId: GroupId, nonce: bigint) => Promise<WireBatch>;
/** Decode a batch a reader reconstructed from calldata. */
export declare function decodeWireBatch(data: Hex): WireBatch;
export interface OnChainTransportOptions {
    /** The one group registry every group lives in (plan §3.1). */
    registry: Address;
    /** Submits writes (pays gas; not necessarily the author). */
    signer: WriteSigner;
    provider: ReadProvider;
    chainId: number;
    /** The member this process acts as; its key hash proves membership on write. */
    me: Member;
    /**
     * Publish complete batches in calldata so a reader can recover history from
     * receipts alone. Defaults to true. Set false only for the legacy
     * commitment-only reference path, which requires an external batch source.
     */
    fullBatch?: boolean;
    /** Produce a ciphertext for one recipient. Omit for a read-only transport. */
    seal?: (to: Member, plaintext: Uint8Array) => Promise<Hex>;
    /** Open a ciphertext addressed to this member. */
    open?: (ciphertext: Hex) => Promise<Uint8Array>;
    /**
     * Fetch a batch's calldata for a given nonce. The transport verifies it
     * against the stored commitment, so this can be any source (an RPC tx lookup,
     * a log scan, an indexer) — the commitment is what makes it trustworthy.
     */
    fetchBatch?: (groupId: GroupId, nonce: bigint) => Promise<WireBatch>;
    /**
     * Where posted batches are remembered, keyed `groupId:nonce`.
     *
     * A production reader supplies `fetchBatch` (a log scan or indexer). This is
     * the in-process alternative: a transport records every batch it posts, and
     * two transports that share one store can read each other's batches — which is
     * what lets a test (or a UI holding several accounts) behave like two members
     * of the same group without a chain indexer.
     */
    batchStore?: Map<string, WireBatch>;
    /**
     * Resolve recipient keys at send time (plan §3.2a). Supply the `KeyRegistry`
     * client so a batch is sealed to each member's *current* key and refused if any
     * is missing, revoked, or the wrong size for its kind.
     *
     * Omitted only for tests and for read-only transports; a transport that seals
     * to `me`'s stored pubkeys without re-reading keeps whatever stale or invalid
     * key the member set happened to capture.
     */
    keys?: KeyRegistryReader;
}
export declare class OnChainTransport implements MessagingTransport {
    #private;
    readonly name: "ethereum";
    /** This transport carries identity, so the conformance suite can drive the
     *  negative case through `sendAs`. */
    readonly senderIdentity = true;
    /**
     * The registry used to resolve recipient keys at send time, if any.
     *
     * Exposed read-only so a caller (and the conformance suite) can tell whether
     * this transport re-reads keys on send or trusts the member set's captured
     * material. `swapKeysForTesting` exists so the suite can drive the revocation
     * case against a real chain without needing a live `KeyRegistry` deployment.
     */
    get keys(): KeyRegistryReader | undefined;
    /** Test-only: replace the key resolver and return the previous one. */
    swapKeysForTesting(next: KeyRegistryReader | undefined): KeyRegistryReader | undefined;
    /**
     * The wire batches this process posted, for persisting across invocations.
     *
     * A CLI (or any short-lived process) can hand these to the next process's
     * `batchStore`, which is what lets `receive` verify reconstructed calldata
     * against a stored commitment without an indexer.
     */
    postedBatches(): [string, WireBatch][];
    constructor(opts: OnChainTransportOptions);
    get chainId(): number;
    create(groupId: GroupId, members: Member[], opts?: {
        epoch?: bigint;
        groupSeed?: Hex;
    }): Promise<GroupState>;
    /**
     * Install the next epoch's group key and seal it to the members as a batch
     * (plan §3.1a, §5 M-4).
     *
     * Rotation is not optional: a removed member still holds the previous key, so
     * a membership change that kept it would let them read everything sent after
     * they left. `GroupRegistry.setMembership` refuses that, and this method is the
     * only path the transport gives you to change membership.
     *
     * The new key is distributed through the *same* per-member seal path as a
     * message, so there is no second mechanism to secure — and the batch it rides
     * in is committed under the new epoch, so a member that collects it can tell
     * which epoch it belongs to.
     */
    rotateGroupKey(groupId: GroupId): Promise<{
        epoch: bigint;
        keyCommitment: Hex;
    }>;
    /**
     * The group key for an epoch, if this process can derive it.
     *
     * `unsealGroupKey` is the path a member uses: it collects the sealed key from
     * the batches it can read and checks it against the chain's commitment.
     */
    collectGroupKey(groupId: GroupId, epoch: bigint): Promise<Hex>;
    addMember(groupId: GroupId, member: Member): Promise<GroupState>;
    removeMember(groupId: GroupId, member: Member): Promise<GroupState>;
    send(groupId: GroupId, plaintext: Uint8Array): Promise<MessageId>;
    /**
     * Send several independent messages as one on-chain batch (plan §5 M-3).
     *
     * The whole point is that the fixed cost — witness hashing, the commitment,
     * one transaction, one set of storage writes — is paid once regardless of how
     * many messages ride along. The batch is atomic: if any recipient's key is
     * unusable the entire batch is refused, never partially delivered.
     */
    sendBatch(groupId: GroupId, plaintexts: readonly Uint8Array[]): Promise<MessageId>;
    /** Send as an explicit member, so the conformance suite can test refusal. */
    sendAs(sender: Member, groupId: GroupId, plaintext: Uint8Array): Promise<MessageId>;
    /**
     * Fetch a recorded batch by nonce through receipt recovery (K-3 helper).
     *
     * The same source `receive` uses when a reader has no in-process store: a
     * log scan over `BatchCommitted` plus the committing transaction's input,
     * verified against the stored on-chain commitment. Exists as a method so
     * callers without a `fetchBatch` option (the relay, tests) can still
     * reconstruct history they did not post.
     */
    fetchReceiptBatch(groupId: GroupId, nonce: bigint): Promise<WireBatch>;
    /**
     * Post a batch of already-built ciphertext entries (K-3: MLS over the record).
     *
     * Identical commit path to `send` — same commitment, same full-batch calldata,
     * same authorship check, same stored record — but the caller supplies entries
     * instead of plaintexts. MLS ciphertext is group-addressed (one ciphertext
     * decrypts for every member), so the MLS relay duplicates one ciphertext per
     * member rather than KEM-sealing distinct copies. The shape invariant counts
     * entries, not distinct bytes, so such a batch is valid, satisfies the K-1
     * predicate, and carries the same K-2 statement as any other batch.
     *
     * Deliberately not part of `MessagingTransport`: only writers that understand
     * group-addressed ciphertext should use it, and the interface stays
     * KEM-shaped for the transports the conformance suite runs against.
     */
    sendRawBatch(sender: Member, groupId: GroupId, entries: readonly SealedEntry[], kind?: BatchKind): Promise<MessageId>;
    receive(groupId: GroupId, member: Member, cursor?: Cursor): Promise<Uint8Array[]>;
    describe(groupId: GroupId): Promise<GroupDescriptor>;
}
/** Validate every member key, failing the whole operation on any bad one. */
export declare function assertKeysValid(members: readonly Pick<Member, "kindId" | "pubkey">[]): void;
