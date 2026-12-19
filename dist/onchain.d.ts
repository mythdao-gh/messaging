import type { Address, Hex, ReadProvider, WriteSigner } from "@mythdao/contract-api";
import type { Cursor, GroupDescriptor, GroupId, GroupState, Member, MessageId, MessagingTransport } from "./types.js";
import { type BatchHeader } from "./batch.js";
import { type SealedEntry } from "./keys.js";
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
    constructor(opts: OnChainTransportOptions);
    get chainId(): number;
    create(groupId: GroupId, members: Member[], opts?: {
        epoch?: bigint;
    }): Promise<GroupState>;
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
    receive(groupId: GroupId, member: Member, cursor?: Cursor): Promise<Uint8Array[]>;
    describe(groupId: GroupId): Promise<GroupDescriptor>;
}
/** Validate every member key, failing the whole operation on any bad one. */
export declare function assertKeysValid(members: readonly Pick<Member, "kindId" | "pubkey">[]): void;
