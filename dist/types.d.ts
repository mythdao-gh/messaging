/**
 * The shared group-messaging interface (plan §1) and the pure decision
 * functions both transports sit on (plan §3.2b).
 *
 * ## Why the decisions are separate `view` functions
 *
 * Validation and authorship are deliberately pure functions of public inputs,
 * with no I/O and no state of their own. That is what lets a future ZK layer
 * (plan K-1/K-2) replace the *check* with a *proof* about the same inputs
 * without touching the transports or the interface. Anything that needed to
 * branch on caller identity, or on state a circuit could not see, would
 * foreclose that — so nothing here does.
 *
 * The functions therefore take the values a proof would take as public inputs
 * and return a decision, never throw for a *decision* (only for programmer
 * error such as a missing argument).
 */
import type { Address, Hex } from "@mythdao/contract-api";
/** A stable group identity, transport-independent (plan §1). */
export type GroupId = Hex;
/** A member: an account plus one of its published encryption keys. */
export interface Member {
    /** The account the key belongs to (the registry's principal). */
    account: Address;
    /** `keccak256(kind name)` — taken from the registry, never re-derived. */
    kindId: Hex;
    /** The key bytes, opaque to this layer except for the kind's length rule. */
    pubkey: Hex;
}
/** How far a reader has consumed a group. Opaque to callers. */
export interface Cursor {
    /** Transport-defined position; the on-chain transport uses a block number. */
    readonly position: bigint;
}
/** A group's public description, comparable across transports. */
export interface GroupDescriptor {
    id: GroupId;
    /** The membership this transport reports, in canonical order. */
    members: Member[];
    /** The group's current epoch. Bumped on every membership or key change. */
    epoch: bigint;
}
/** The result of creating or changing a group. */
export interface GroupState extends GroupDescriptor {
    /** Keys to seal future messages to, newest first, per member. */
    recipientKeys: {
        account: Address;
        keyHash: Hex;
    }[];
}
export interface CreateOpts {
    /** Epoch to start at; defaults to 0. */
    epoch?: bigint;
}
export interface MessagingTransport {
    /** The transport's name, for reporting only — never for behaviour. */
    readonly name: "ethereum" | "mls";
    /**
     * Whether this transport carries caller identity into `send`.
     *
     * A transport that can (the on-chain one, where `msg.sender` is real) must
     * also implement `sendAs` so the conformance suite can drive the negative
     * case. A transport with no caller identity (an in-memory reference) omits
     * both, and the pure `isAuthorizedSender` decision is then the only check —
     * which is exactly the decision K-2 will replace with a proof.
     */
    readonly senderIdentity?: boolean;
    sendAs?(sender: Member, group: GroupId, plaintext: Uint8Array): Promise<MessageId>;
    create(group: GroupId, members: Member[], opts?: CreateOpts): Promise<GroupState>;
    addMember(group: GroupId, member: Member): Promise<GroupState>;
    removeMember(group: GroupId, member: Member): Promise<GroupState>;
    /** Encrypt one plaintext for every member, as one batch. */
    send(group: GroupId, plaintext: Uint8Array): Promise<MessageId>;
    /**
     * Encrypt several plaintexts for every member as ONE batch (plan §5 M-3).
     *
     * Optional, because it is an efficiency shape rather than a semantic one: a
     * transport without it is still conformant and can loop over `send`. Where it
     * exists the batch is atomic — one bad recipient refuses the whole batch.
     */
    sendBatch?(group: GroupId, plaintexts: readonly Uint8Array[]): Promise<MessageId>;
    /** Decrypt the messages addressed to a member since a cursor. */
    receive(group: GroupId, member: Member, cursor?: Cursor): Promise<Uint8Array[]>;
    describe(group: GroupId): Promise<GroupDescriptor>;
}
/** Opaque message identity returned by `send`. */
export type MessageId = Hex;
/**
 * Everything a shared conformance test needs from a transport. Kept separate
 * from `MessagingTransport` so the suite can be run against either one without
 * the transport having to expose test-only affordances.
 */
export interface ConformanceTarget {
    readonly transport: MessagingTransport;
    /** An account that can act as the sender and pay for writes. */
    readonly sender: Member;
    /** One or more other members in good standing. */
    readonly peers: Member[];
    /** A member that will be removed during the run. */
    readonly leaving: Member;
}
