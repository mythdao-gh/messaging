/**
 * Batch encoding and commitments (plan §3.1, §3.2).
 *
 * A batch is *declared* before ciphertext is produced: the group, the epoch, the
 * exact member set and their key hashes. Only then is a commitment computed and
 * the ciphertexts sealed. That ordering is what lets K-1 (validation proof) and
 * K-2 (sender proof) attest to a statement that already exists on chain.
 *
 * The encoding is canonical and total: two implementations that see the same
 * members produce the same commitment, which is what makes the conformance
 * vectors meaningful.
 */
import { AbiCoder, keccak256 } from "ethers";
const coder = AbiCoder.defaultAbiCoder();
/** The `kind` a header declares, defaulting to an ordinary message. */
export function batchKind(header) {
    return header.kind ?? "message";
}
/**
 * Canonical membership root.
 *
 * Each member contributes `keccak256(abi.encode(account, kindId, pubkey))`; the
 * entries are sorted before hashing the list, so the root depends on *who* is in
 * the group and not on the order the caller happened to list them. Sorting is
 * what makes the root a stable proof input (K-1/K-2) rather than a function of
 * insertion order.
 */
export function membershipRoot(members) {
    const leaves = members.map((m) => keccak256(coder.encode(["address", "bytes32", "bytes"], [m.account, m.kindId, m.pubkey])));
    leaves.sort();
    return keccak256(coder.encode(["bytes32[]"], [leaves]));
}
/** A member's registry key hash, as a batch declares it. */
export function memberKeyHash(m) {
    return keccak256(coder.encode(["bytes32", "bytes"], [m.kindId, m.pubkey]));
}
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
export function batchCommitment(header, entries) {
    const encoded = coder.encode(["bytes32", "uint256", "bytes32", "uint256", "uint8", "tuple(uint256,bytes32,address,bytes)[]"], [
        header.groupId,
        header.epoch,
        header.membershipRoot,
        header.nonce,
        batchKind(header) === "group-key" ? 1 : 0,
        entries.map((e) => [BigInt(e.messageIndex), e.keyHash, e.account, e.ciphertext]),
    ]);
    return keccak256(encoded);
}
/**
 * Turn validated plans plus per-member ciphertexts into one sealed batch.
 *
 * Entries are ordered canonically — by `messageIndex`, then by key hash — so a
 * commitment does not depend on map iteration order in the caller's language,
 * and two senders that seal the same messages agree on the commitment.
 */
export function sealBatch(header, entries) {
    const ordered = [...entries].sort(compareEntries);
    return { header, entries: ordered, commitment: batchCommitment(header, ordered) };
}
/** The canonical entry order: message first, then recipient key hash. */
export function compareEntries(a, b) {
    if (a.messageIndex !== b.messageIndex)
        return a.messageIndex - b.messageIndex;
    return a.keyHash < b.keyHash ? -1 : a.keyHash > b.keyHash ? 1 : 0;
}
/** A header for a plan. */
export function headerFor(plan, nonce) {
    return { groupId: plan.groupId, epoch: plan.epoch, membershipRoot: membershipRoot(plan.members), nonce };
}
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
export function batchShapeErrors(entries, memberCount, messageCount) {
    const errors = [];
    if (messageCount < 0)
        errors.push("message count is negative");
    const perMessage = new Map();
    for (const e of entries) {
        if (!Number.isInteger(e.messageIndex) || e.messageIndex < 0) {
            errors.push(`entry has a non-integer message index (${e.messageIndex})`);
            continue;
        }
        if (e.messageIndex >= messageCount) {
            errors.push(`entry refers to message ${e.messageIndex}, but the batch has ${messageCount}`);
        }
        perMessage.set(e.messageIndex, (perMessage.get(e.messageIndex) ?? 0) + 1);
    }
    for (let i = 0; i < messageCount; i++) {
        const got = perMessage.get(i) ?? 0;
        if (got !== memberCount) {
            errors.push(`message ${i} is sealed to ${got} of ${memberCount} members`);
        }
    }
    return errors;
}
/** The highest message index in a set of entries, plus one — the batch's message count. */
export function batchShapeMessageCount(entries) {
    return entries.reduce((max, e) => Math.max(max, e.messageIndex + 1), 0);
}
/** The canonical member order used wherever a member list is serialized. */
export function canonicalMembers(members) {
    const key = (m) => `${m.account.toLowerCase()}:${m.kindId.toLowerCase()}:${m.pubkey.toLowerCase()}`;
    return [...members].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}
