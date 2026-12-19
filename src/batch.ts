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
import type { Address, Hex } from "@mythdao/contract-api";
import type { BatchPlan, SealedEntry } from "./keys.js";
import type { Member } from "./types.js";

const coder = AbiCoder.defaultAbiCoder();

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
export function membershipRoot(members: readonly BatchMember[]): Hex {
  const leaves = members.map(
    (m) => keccak256(coder.encode(["address", "bytes32", "bytes"], [m.account, m.kindId, m.pubkey]) as Hex) as Hex,
  );
  leaves.sort();
  return keccak256(coder.encode(["bytes32[]"], [leaves]) as Hex) as Hex;
}

/** A member's registry key hash, as a batch declares it. */
export function memberKeyHash(m: Pick<Member, "kindId" | "pubkey">): Hex {
  return keccak256(coder.encode(["bytes32", "bytes"], [m.kindId, m.pubkey]) as Hex) as Hex;
}

/**
 * The commitment a batch posts on chain.
 *
 * Covers the header *and* the ordered sealed entries, so a sender cannot swap a
 * ciphertext after the commitment is made, and a reader can verify what it
 * reconstructs from calldata against the stored commitment.
 */
export function batchCommitment(header: BatchHeader, entries: readonly SealedEntry[]): Hex {
  const encoded = coder.encode(
    ["bytes32", "uint256", "bytes32", "uint256", "tuple(bytes32,address,bytes)[]"],
    [
      header.groupId,
      header.epoch,
      header.membershipRoot,
      header.nonce,
      entries.map((e) => [e.keyHash, e.account, e.ciphertext]),
    ],
  );
  return keccak256(encoded as Hex) as Hex;
}

/**
 * Turn a validated plan plus per-member ciphertexts into a sealed batch.
 *
 * Orders entries canonically (by key hash) so a commitment does not depend on
 * map iteration order in the caller's language.
 */
export function sealBatch(
  header: BatchHeader,
  entries: readonly SealedEntry[],
): { header: BatchHeader; entries: SealedEntry[]; commitment: Hex } {
  const ordered = [...entries].sort((a, b) => (a.keyHash < b.keyHash ? -1 : a.keyHash > b.keyHash ? 1 : 0));
  return { header, entries: ordered, commitment: batchCommitment(header, ordered) };
}

/** A header for a plan. */
export function headerFor(plan: Pick<BatchPlan, "groupId" | "epoch" | "members">, nonce: bigint): BatchHeader {
  return { groupId: plan.groupId, epoch: plan.epoch, membershipRoot: membershipRoot(plan.members), nonce };
}

/** The canonical member order used wherever a member list is serialized. */
export function canonicalMembers<T extends BatchMember>(members: readonly T[]): T[] {
  const key = (m: BatchMember) =>
    `${m.account.toLowerCase()}:${m.kindId.toLowerCase()}:${m.pubkey.toLowerCase()}`;
  return [...members].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

export type { Address };