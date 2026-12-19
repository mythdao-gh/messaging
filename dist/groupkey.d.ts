import type { Hex } from "@mythdao/contract-api";
/**
 * Derive a group key for an epoch.
 *
 * Deliberately a plain KDF over (group, epoch, seed) rather than a ratchet: the
 * seed is small and can be handed to a member that joins late, and a member that
 * missed epochs 3..7 can be given the seed for 8 without replaying history.
 *
 * **The seed is the secret.** It is not derived from anything on chain and must
 * never be published; a caller that loses it can still read future epochs only
 * if someone re-sends a seed.
 */
export declare function deriveGroupKey(groupId: Hex, epoch: bigint, seed: Hex): Hex;
/**
 * The commitment the chain stores for a group key.
 *
 * The chain never learns the key, only that a specific value was installed for
 * an epoch. A reader compares its own key against it: a mismatch means the key
 * it holds is not the current one, which is how a member detects it missed a
 * rotation without trusting a message.
 */
export declare function groupKeyCommitment(groupKey: Hex): Hex;
/** A fresh random seed for a group. 32 bytes, matching the commitment. */
export declare function randomGroupSeed(cryptoObj?: {
    getRandomValues(a: Uint8Array): Uint8Array;
}): Hex;
