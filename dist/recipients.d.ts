/**
 * Where a batch's recipient keys come from (plan §3.2a, §5 M-2).
 *
 * A group stores *which* keys it speaks to — `KeyRegistry` key hashes — and the
 * registry is permissionless: nothing verified a key when it was published, and
 * nothing prevents it being revoked or superseded afterwards. So a sender
 * cannot treat a stored key hash as authoritative material. It resolves the hash
 * against the registry *at send time*, and refuses the batch if any member's key
 * is missing, revoked, or wrong-sized for its kind.
 *
 * Fail-closed is deliberate. Dropping a bad recipient would still produce a
 * batch that commits, but it would deliver to fewer people than the member set
 * says — a confidentiality bug that looks like a successful send. Refusing the
 * whole batch is the only safe outcome.
 *
 * This module is also the seam K-1 (validation proof) plugs into: `resolveBatch`
 * is a single `view`-only function of the member set and the registry, which is
 * exactly the shape a circuit can attest to.
 */
import type { Address, Hex } from "@mythdao/contract-api";
import type { Member } from "./types.js";
/**
 * The part of the `KeyRegistry` client this layer needs.
 *
 * Declared structurally rather than importing the client type so the messaging
 * package stays testable with a stub, and so a reader can see the whole
 * dependency at a glance: one call, returning keys newest-first.
 */
export interface KeyRegistryReader {
    recipientKeys(account: Address, scope?: Hex): Promise<RegistryKeyView[]>;
}
/** A registry key, in the shape `@mythdao/contract-api`'s client returns it. */
export interface RegistryKeyView {
    keyHash: Hex;
    account: Address;
    kindId: Hex;
    pubkey: Hex;
    revoked: boolean;
}
/** A recipient's resolved, publishable key material. */
export interface ResolvedRecipient {
    account: Address;
    kindId: Hex;
    pubkey: Hex;
    keyHash: Hex;
}
/** Why a group's recipient set could not be resolved. */
export declare class RecipientResolutionError extends Error {
    /** One entry per member that failed, so callers can report all of them. */
    readonly failures: readonly {
        account: Address;
        reason: string;
    }[];
    constructor(message: string, 
    /** One entry per member that failed, so callers can report all of them. */
    failures: readonly {
        account: Address;
        reason: string;
    }[]);
}
/**
 * Resolve each member's current key against the registry.
 *
 * `members` names the kind it expects; the registry's newest unrevoked key of
 * *that kind* wins. Requiring the kind to match is what stops a group silently
 * moving from, say, `ml-kem-768` to something with a different security
 * parameter set under the same account.
 *
 * Throws `RecipientResolutionError` listing every failure rather than the first,
 * because a sender usually wants to see all the broken recipients at once.
 */
export declare function resolveBatch(members: readonly Pick<Member, "account" | "kindId">[], registry: KeyRegistryReader, scope?: Hex): Promise<ResolvedRecipient[]>;
