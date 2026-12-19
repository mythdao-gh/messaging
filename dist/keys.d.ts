import type { Hex } from "@mythdao/contract-api";
import type { Member } from "./types.js";
/**
 * Length rules per key kind, in bytes of public key material.
 *
 * A kind absent from this table is accepted at any non-zero length: the
 * permissionless registry deliberately allows kinds nothing has standardized
 * yet (plan §0), and refusing to *receive* from such a kind would make a newly
 * autoresearched scheme unusable — the opposite of the registry's design.
 *
 * A kind present here is validated strictly. This is the fail-closed rule from
 * plan §3.2a: a malformed key for a *known* kind fails the whole batch rather
 * than being skipped or sealed to blindly.
 */
export declare const KNOWN_KEY_LENGTHS: Readonly<Record<string, number>>;
/** A key kind's declared canonical name, when this layer knows it. */
export declare function keyKindName(kindId: Hex, names?: Readonly<Record<string, string>>): string | undefined;
/**
 * Is this member's key acceptable for sealing to?
 *
 * Returns a *decision*, never throws for a decision — the reason is returned so
 * a caller can fail the batch with a precise error (plan §3.2a: a silently
 * narrowed batch is a confidentiality bug).
 */
export type KeyVerdict = {
    ok: true;
    kind: "known" | "unconstrained";
    expectedBytes?: number;
} | {
    ok: false;
    reason: "not-hex" | "empty" | "wrong-length";
    expectedBytes?: number;
    actualBytes: number;
};
/**
 * Validate a member key against its kind.
 *
 * `keyNames` maps `kindId -> canonical name` for kinds that have a length rule.
 * Pass the result of `knownKeyNames()` when validating against this layer's
 * defaults, or a richer map when a transport knows more kinds.
 */
export declare function validateMemberKey(member: Pick<Member, "kindId" | "pubkey">, keyNames?: Readonly<Record<string, string>>): KeyVerdict;
/** The default `kindId -> name` map, for callers that only know ids. */
export declare function knownKeyNames(kinds?: Record<string, string>): Record<string, string>;
/**
 * How a batch's plaintexts are meant to be read.
 *
 * Group-key distribution legitimately travels through the same sealed-batch path
 * as a message (plan §3.1a: one mechanism, no second thing to secure), but a key
 * is control data, not a message: if `receive` returned it, a member's inbox
 * would grow a phantom entry every rotation. The kind travels inside the
 * commitment, so a reader knows how to classify a batch without trusting the
 * writer's word for it.
 */
export type BatchKind = "message" | "group-key";
/** A single recipient's sealed payload inside a batch. */
export interface SealedEntry {
    /** Which send within the batch this entry belongs to (M-3 batching). */
    messageIndex: number;
    /** The `KeyRegistry` key hash the entry was sealed to. */
    keyHash: Hex;
    /** The member's account. */
    account: string;
    /** Ciphertext for that member. */
    ciphertext: Hex;
}
/** What a batch declares before any ciphertext is produced (plan §3.2b). */
export interface BatchPlan {
    groupId: Hex;
    epoch: bigint;
    /** Members, in canonical order, as the batch commits to them. */
    members: readonly Pick<Member, "account" | "kindId" | "pubkey">[];
    /** Each member's registry key hash, aligned with `members`. */
    keyHashes: readonly Hex[];
}
/**
 * Validate every member key in a batch plan.
 *
 * This is the fail-closed gate from plan §3.2a and the future K-1 circuit's
 * input. Returns one verdict per member so a transport can report all failures
 * at once rather than the first.
 */
export declare function validateBatch(plan: Pick<BatchPlan, "members" | "keyHashes">, keyNames?: Readonly<Record<string, string>>): KeyVerdict[];
/** Whether every member key in the plan is acceptable. */
export declare function batchHasOnlyValidKeys(plan: Pick<BatchPlan, "members" | "keyHashes">, keyNames?: Readonly<Record<string, string>>): boolean;
/**
 * May `sender` write to this group?
 *
 * Mirrors the on-chain writer's check, expressed as a decision so K-2 can
 * replace it with "some current member wrote this" without changing the shape.
 * Note it takes the *membership* explicitly rather than reading it: that is the
 * public input a sender proof will attest to.
 */
export declare function isAuthorizedSender(membership: readonly Pick<Member, "account" | "kindId">[], sender: Pick<Member, "account" | "kindId">): boolean;
/** The public inputs a future sender proof (K-2) would attest to. */
export interface SenderProofInputs {
    groupId: Hex;
    epoch: bigint;
    /** Commitment to the batch the proof accompanies. */
    batchCommitment: Hex;
    /** Root over the group's membership at `epoch`. */
    membershipRoot: Hex;
}
/**
 * Build the public inputs for a sender proof.
 *
 * No proof exists yet; this names the inputs so v1 stores and exposes exactly
 * what a proof will need (plan §3.1: "the stored record is the proof's public
 * input"). A transport that cannot fill a field has a storage gap, not a
 * convenience problem.
 */
export declare function senderProofInputs(groupId: Hex, epoch: bigint, batchCommitment: Hex, membershipRoot: Hex): SenderProofInputs;
