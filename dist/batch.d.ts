import type { Address, Hex } from "@mythdao/contract-api";
import type { BatchPlan, SealedEntry } from "./keys.js";
import type { Member } from "./types.js";
/** The header a batch commits to, in the order it is hashed. */
export interface BatchHeader {
    groupId: Hex;
    epoch: bigint;
    /** keccak256 of the canonical member set (see `membershipRoot`). */
    membershipRoot: Hex;
    /** Monotonic per-group counter, so two identical batches stay distinct. */
    nonce: bigint;
}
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
 */
export declare function batchCommitment(header: BatchHeader, entries: readonly SealedEntry[]): Hex;
/**
 * Turn a validated plan plus per-member ciphertexts into a sealed batch.
 *
 * Orders entries canonically (by key hash) so a commitment does not depend on
 * map iteration order in the caller's language.
 */
export declare function sealBatch(header: BatchHeader, entries: readonly SealedEntry[]): {
    header: BatchHeader;
    entries: SealedEntry[];
    commitment: Hex;
};
/** A header for a plan. */
export declare function headerFor(plan: Pick<BatchPlan, "groupId" | "epoch" | "members">, nonce: bigint): BatchHeader;
/** The canonical member order used wherever a member list is serialized. */
export declare function canonicalMembers<T extends BatchMember>(members: readonly T[]): T[];
export type { Address };
