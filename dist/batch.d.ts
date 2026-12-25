import type { Address, Hex } from "@mythdao/contract-api";
import type { BatchKind, BatchPlan, SealedEntry } from "./keys.js";
import type { Member } from "./types.js";
/** The header a batch commits to, in the order it is hashed. */
export interface BatchHeader {
    groupId: Hex;
    epoch: bigint;
    /** keccak256 of the canonical member set (see `membershipRoot`). */
    membershipRoot: Hex;
    /** Monotonic per-group counter, so two identical batches stay distinct. */
    nonce: bigint;
    /**
     * What the batch carries. Defaults to a message so existing callers and
     * vectors keep their meaning; a group-key batch is disclosed as such to
     * readers, who must not surface it as a message.
     */
    kind?: BatchKind;
}
/** The `kind` a header declares, defaulting to an ordinary message. */
export declare function batchKind(header: BatchHeader): BatchKind;
/** A member as the batch sees it: enough to identify and validate its key. */
export type BatchMember = Pick<Member, "account" | "kindId" | "pubkey">;
/**
 * Canonical membership root.
 *
 * Each member contributes `keccak256(abi.encode(account, kindId, pubkey))`; the
 * entries are sorted before hashing the list, so the root depends on *who* is in
 * the group and not on the order the caller happened to list them. Sorting is
 * what makes the root a stable proof input (K-1/K-2) rather than a function of
 * insertion order.
 */
export declare function membershipRoot(members: readonly BatchMember[]): Hex;
/** A member's registry key hash, as a batch declares it. */
export declare function memberKeyHash(m: Pick<Member, "kindId" | "pubkey">): Hex;
/**
 * The commitment a batch posts on chain.
 *
 * Covers the header *and* the ordered sealed entries, so a sender cannot swap a
 * ciphertext after the commitment is made, and a reader can verify what it
 * reconstructs from calldata against the stored commitment.
 *
 * Entries carry their `messageIndex`, so one on-chain batch can hold several
 * independent sends (M-3). The index is inside the commitment, so a reader can
 * reassemble which ciphertext belongs to which message without trusting
 * calldata order.
 */
export declare function batchCommitment(header: BatchHeader, entries: readonly SealedEntry[]): Hex;
/**
 * Turn validated plans plus per-member ciphertexts into one sealed batch.
 *
 * Entries are ordered canonically — by `messageIndex`, then by key hash — so a
 * commitment does not depend on map iteration order in the caller's language,
 * and two senders that seal the same messages agree on the commitment.
 */
export declare function sealBatch(header: BatchHeader, entries: readonly SealedEntry[]): {
    header: BatchHeader;
    entries: SealedEntry[];
    commitment: Hex;
};
/** The canonical entry order: message first, then recipient key hash. */
export declare function compareEntries(a: SealedEntry, b: SealedEntry): number;
/** A header for a plan. */
export declare function headerFor(plan: Pick<BatchPlan, "groupId" | "epoch" | "members">, nonce: bigint): BatchHeader;
/**
 * Check a batch's shape before it is committed: every message must be sealed to
 * every member exactly once, and message indexes must be dense from zero.
 *
 * This is the atomic-rejection rule from plan §5 (M-3). A batch that addresses
 * only some members would silently narrow delivery, which is a confidentiality
 * bug rather than a convenience, so the whole batch is refused instead.
 *
 * Returns the reasons it is malformed; empty means well formed.
 */
export declare function batchShapeErrors(entries: readonly SealedEntry[], memberCount: number, messageCount: number): string[];
/** The highest message index in a set of entries, plus one — the batch's message count. */
export declare function batchShapeMessageCount(entries: readonly SealedEntry[]): number;
/** The canonical member order used wherever a member list is serialized. */
export declare function canonicalMembers<T extends BatchMember>(members: readonly T[]): T[];
export type { Address };
