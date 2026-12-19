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
import { validateMemberKey, type KeyVerdict } from "./keys.js";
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
export class RecipientResolutionError extends Error {
  constructor(
    message: string,
    /** One entry per member that failed, so callers can report all of them. */
    readonly failures: readonly { account: Address; reason: string }[],
  ) {
    super(message);
    this.name = "RecipientResolutionError";
  }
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
export async function resolveBatch(
  members: readonly Pick<Member, "account" | "kindId">[],
  registry: KeyRegistryReader,
  scope?: Hex,
): Promise<ResolvedRecipient[]> {
  const failures: { account: Address; reason: string }[] = [];
  const resolved: ResolvedRecipient[] = [];

  for (const m of members) {
    let keys: RegistryKeyView[];
    try {
      keys = await registry.recipientKeys(m.account, scope);
    } catch (e) {
      failures.push({ account: m.account, reason: `registry read failed: ${(e as Error).message}` });
      continue;
    }

    const usable = keys.filter((k) => !k.revoked && k.kindId.toLowerCase() === m.kindId.toLowerCase());
    if (usable.length === 0) {
      const why = keys.length === 0 ? "no keys published" : "no active key of the expected kind";
      failures.push({ account: m.account, reason: why });
      continue;
    }

    // `recipientKeys` is newest-first, so the first usable key is the current one.
    const current = usable[0]!;
    const verdict: KeyVerdict = validateMemberKey({ kindId: current.kindId, pubkey: current.pubkey });
    if (!verdict.ok) {
      failures.push({ account: m.account, reason: `invalid key material: ${verdict.reason}` });
      continue;
    }

    resolved.push({
      account: m.account,
      kindId: current.kindId,
      pubkey: current.pubkey,
      keyHash: current.keyHash,
    });
  }

  if (failures.length > 0) {
    throw new RecipientResolutionError(
      `cannot seal: ${failures.length} of ${members.length} recipient keys are unusable ` +
        `(${failures.map((f) => `${f.account}: ${f.reason}`).join("; ")})`,
      failures,
    );
  }
  return resolved;
}