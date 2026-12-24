/**
 * The MLS transport (plan §2, §5 M-5).
 *
 * Thin, on purpose: `ts-mls` implements RFC 9420, and this adapter's whole job is
 * to map the shared interface onto it. Where the on-chain transport *is* the
 * authority (it decides membership and order), MLS is a per-client state machine
 * and the transport only moves ciphertext. That difference drives every choice
 * here.
 *
 * ## What this adapter actually maps
 *
 * - `Member` -> an MLS credential. The shared `Member` carries a registry pubkey
 *   and kind; MLS credentials carry an identity plus a signature key. This maps
 *   the *account* to the MLS identity, so the same `Member` means the same person
 *   on both transports.
 * - `GroupId` -> the MLS `group_id`. Both are caller-chosen opaque bytes, so no
 *   translation is needed beyond encoding.
 * - `send`/`receive` -> `createApplicationMessage` / `processMessage`. The
 *   ciphertext is an MLS `PublicMessage` or `PrivateMessage` in wire form,
 *   opaque to the interface (plan §1: "ciphertext is opaque and authenticated").
 *
 * ## Where it differs from the on-chain transport, and why that is correct
 *
 * - **Membership changes are commits, not writes.** `addMember` produces an MLS
 *   commit plus a Welcome; the Welcome must reach the added member out of band
 *   (an application message, a QR code, a link). MLS has no notion of a group
 *   anyone can write to, so the transport cannot deliver it for you.
 * - **`send` needs the sender's state.** MLS ratchets per sender, so `send` takes
 *   the sending client rather than an implicit "me". A transport instance is
 *   bound to one client (see `MlsTransport`), which keeps the shared interface's
 *   shape while the state lives on the instance.
 * - **No fail-closed key validation here.** The plan's §3.2a validation is about
 *   *the Ethereum transport trusting registry keys*. MLS authenticates its own
 *   leaf nodes cryptographically, so re-reading the key registry would add
 *   nothing. The adapter still requires that a member's MLS identity matches its
 *   account, so a caller cannot silently address the wrong person.
 *
 * ## Ordering
 *
 * MLS is strict about order: a commit must be processed before anything from the
 * epoch it creates. This adapter never reorders, never drops, and surfaces a
 * processing failure rather than skipping the message — a skipped commit would
 * desynchronise the client permanently.
 */
import { type CiphersuiteName, type ClientState, type CryptoProvider, type KeyPackage, type MlsContext, type PrivateKeyPackage } from "ts-mls";
import { getCiphersuiteImpl } from "ts-mls";
import type { Address, Hex } from "@mythdao/contract-api";
import type { Cursor, GroupDescriptor, GroupId, GroupState, Member, MessageId, MessagingTransport } from "./types.js";
/** The default ciphersuite: X25519 / AES-128-GCM / SHA-256 / Ed25519. */
export declare const DEFAULT_MLS_CIPHERSUITE: CiphersuiteName;
/**
 * A credential that trusts everything.
 *
 * MLS separates *authentication* from *cryptography*: it proves a message came
 * from the holder of a leaf's signature key, and delegates "is this identity the
 * right person for that key" to an `AuthenticationService`. In this system the
 * answer lives in `KeyRegistry` (account -> published key), so the real
 * validator is a registry lookup. This permissive one exists so the conformance
 * suite can run without a chain, and is never a shipping default.
 */
export declare function permissiveAuthService(batchSize?: number): MlsContext["authService"];
/** What a client needs to participate: MLS state plus a way to be found. */
export interface MlsClient {
    /** The account this client speaks for. */
    account: Address;
    /** MLS client state, as returned by create/join/process. */
    state: ClientState;
    /** This client's key package (needed for its own Welcome, and for refresh). */
    keyPackage: KeyPackage;
    /** The secret half of `keyPackage`. */
    privateKeyPackage: PrivateKeyPackage;
}
/** Options for building a transport. */
export interface MlsTransportOptions {
    /** The client this transport instance acts as. */
    client: MlsClient;
    /** Ciphersuite; defaults to `DEFAULT_MLS_CIPHERSUITE`. */
    ciphersuite?: CiphersuiteName;
    /** Resolved ciphersuite, if the caller already built one (avoids a rebuild). */
    suite?: Awaited<ReturnType<typeof getCiphersuiteImpl>>;
    /** Crypto provider; defaults to `ts-mls`'s. */
    provider?: CryptoProvider;
    /** Credential authentication; defaults to permissive (tests only). */
    authService?: MlsContext["authService"];
    /**
     * The relay: where ciphertext goes and comes from.
     *
     * MLS itself has no transport, so the caller supplies one. The default keeps
     * messages in memory, which is enough for the conformance suite and for a
     * single-process UI; a real deployment puts this on whatever channel the
     * participants share (the Ethereum transport, a relay, a file).
     */
    relay?: MlsRelay;
}
/**
 * A place MLS ciphertext can be posted and read.
 *
 * Deliberately dumb: bytes in, bytes out, ordered per group. It must not reorder,
 * because MLS commits are order-sensitive — a commit processed after a message
 * from the epoch it created is a desynchronised client.
 */
export interface MlsRelay {
    post(groupId: GroupId, bytes: Hex): Promise<void>;
    /** Everything posted to `groupId` since `cursor`, in post order. */
    read(groupId: GroupId, cursor: Cursor): Promise<{
        bytes: Hex;
        position: bigint;
    }[]>;
    /**
     * An out-of-band Welcome channel (MLS requires direct delivery).
     *
     * The ratchet tree travels *inside* the Welcome as the `ratchet_tree`
     * extension, which is what makes a Welcome joinable on its own — the plan's
     * "everything a joiner needs" without a second channel for tree state.
     */
    sendWelcome(to: Address, groupId: GroupId, welcome: Hex, 
    /** Log position this member starts reading from; see `joinFromWelcome`. */
    joinAt: bigint): Promise<void>;
    readWelcome(to: Address, groupId: GroupId): Promise<{
        welcome: Hex;
        joinAt: bigint;
    } | undefined>;
    /**
     * A member's published key package.
     *
     * This is MLS's equivalent of the `KeyRegistry` lookup: an Add commit must name
     * the *recipient's own* key package, because the Welcome is encrypted to its
     * public half and only that member holds the private half. A sender cannot
     * invent one — generating a key package for someone else produces a Welcome
     * they can never open.
     */
    publishKeyPackage(account: Address, keyPackage: Hex): Promise<void>;
    keyPackageOf(account: Address): Promise<Hex | undefined>;
}
/** The in-memory relay: ordered, per-group, no persistence. */
export declare class MemoryMlsRelay implements MlsRelay {
    #private;
    post(groupId: GroupId, bytes: Hex): Promise<void>;
    read(groupId: GroupId, cursor: Cursor): Promise<{
        bytes: Hex;
        position: bigint;
    }[]>;
    sendWelcome(to: Address, groupId: GroupId, welcome: Hex, joinAt: bigint): Promise<void>;
    readWelcome(to: Address, groupId: GroupId): Promise<{
        welcome: Hex;
        joinAt: bigint;
    } | undefined>;
    publishKeyPackage(account: Address, keyPackage: Hex): Promise<void>;
    keyPackageOf(account: Address): Promise<Hex | undefined>;
}
export declare class MlsTransport implements MessagingTransport {
    #private;
    readonly name: "mls";
    /**
     * MLS carries sender identity cryptographically (the leaf's signature key), so
     * a non-member cannot produce a valid message at all. That is the same
     * guarantee the on-chain transport asserts with `sendAs`, reached a different
     * way — so the conformance suite's negative case is satisfied structurally
     * rather than by an explicit method.
     */
    readonly senderIdentity = true;
    constructor(opts: MlsTransportOptions);
    /** This transport's client — the MLS analogue of "me". */
    get client(): MlsClient;
    /** Resolved MLS context; built once. */
    context(): Promise<MlsContext>;
    /**
     * Create a group with the caller as its first member.
     *
     * MLS groups are created by one member and everybody else joins through an
     * Add commit. So `members` beyond the creator are added here, one commit each,
     * and their Welcomes are parked in the relay for them to collect — which is
     * what `receive` cannot do for them, because a Welcome is not a group message.
     */
    create(groupId: GroupId, members: Member[], opts?: {
        epoch?: bigint;
    }): Promise<GroupState>;
    addMember(groupId: GroupId, member: Member): Promise<GroupState>;
    removeMember(groupId: GroupId, member: Member): Promise<GroupState>;
    send(groupId: GroupId, plaintext: Uint8Array): Promise<MessageId>;
    sendBatch(groupId: GroupId, plaintexts: readonly Uint8Array[]): Promise<MessageId>;
    /**
     * Process everything addressed to this client since `cursor`.
     *
     * MLS messages are *handshake* (commit/proposal) or *application*. Both must be
     * processed, in order, to keep the client's tree current — but only
     * application messages are returned as plaintext. A commit that fails to
     * process throws rather than being skipped: silently dropping it would leave
     * this client on an epoch nobody else is on.
     */
    receive(groupId: GroupId, member: Member, cursor?: Cursor): Promise<Uint8Array[]>;
    describe(groupId: GroupId): Promise<GroupDescriptor>;
    /**
     * Join a group from a Welcome.
     *
     * Separate from `MessagingTransport` because MLS genuinely has no equivalent
     * operation on the on-chain transport: an MLS client must ingest the Welcome
     * commit before it can read anything, whereas an on-chain member simply reads
     * the chain. Exposing it on the interface would be a lie about the other
     * transport.
     */
    joinFromWelcome(groupId: GroupId, welcome: Hex, members: Member[], 
    /** Log position to start reading from; see the note in the body. */
    joinAt?: bigint): Promise<GroupState>;
    /**
     * The Welcome parked for this client, if any, and the log position it joined at.
     *
     * The position is captured when the Welcome is sent, not when it is collected: a
     * UI may pick a Welcome up long after it was parked, and the log tail at
     * take-time is not the boundary this client joined at.
     */
    takeWelcome(groupId: GroupId): Promise<{
        welcome: Hex;
        joinAt: bigint;
    } | undefined>;
    /**
     * Publish this client's key package so others can Add it.
     *
     * Without this an Add would have to invent the peer's key material, and the
     * Welcome would be encrypted to a key nobody holds — MLS's version of sealing a
     * message to the wrong recipient.
     */
    publishKeyPackage(): Promise<Hex>;
}
/** Hex -> bytes, without depending on a chain library's helper semantics. */
export declare function hexToBytes(hex: Hex): Uint8Array;
/** Bytes -> lowercase hex. */
export declare function bytesToHex(bytes: Uint8Array): Hex;
