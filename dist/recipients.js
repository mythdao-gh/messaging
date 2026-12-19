import { validateMemberKey } from "./keys.js";
/** Why a group's recipient set could not be resolved. */
export class RecipientResolutionError extends Error {
    failures;
    constructor(message, 
    /** One entry per member that failed, so callers can report all of them. */
    failures) {
        super(message);
        this.failures = failures;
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
export async function resolveBatch(members, registry, scope) {
    const failures = [];
    const resolved = [];
    for (const m of members) {
        let keys;
        try {
            keys = await registry.recipientKeys(m.account, scope);
        }
        catch (e) {
            failures.push({ account: m.account, reason: `registry read failed: ${e.message}` });
            continue;
        }
        const usable = keys.filter((k) => !k.revoked && k.kindId.toLowerCase() === m.kindId.toLowerCase());
        if (usable.length === 0) {
            const why = keys.length === 0 ? "no keys published" : "no active key of the expected kind";
            failures.push({ account: m.account, reason: why });
            continue;
        }
        // `recipientKeys` is newest-first, so the first usable key is the current one.
        const current = usable[0];
        const verdict = validateMemberKey({ kindId: current.kindId, pubkey: current.pubkey });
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
        throw new RecipientResolutionError(`cannot seal: ${failures.length} of ${members.length} recipient keys are unusable ` +
            `(${failures.map((f) => `${f.account}: ${f.reason}`).join("; ")})`, failures);
    }
    return resolved;
}
