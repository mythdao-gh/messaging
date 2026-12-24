/**
 * Pure decision functions (plan §3.2a, §3.2b).
 *
 * These are the *only* places that decide "is this key usable" and "may this
 * sender write to this group". They are pure: no I/O, no clock, no state.
 *
 * That is a design requirement, not a style preference. Plan K-1 and K-2
 * replace each of these with a proof about the same public inputs. A decision
 * that read the chain, branched on `msg.sender`, or consulted a cache could not
 * be expressed as a circuit, so keeping them pure is what keeps the ZK layer
 * reachable.
 */
import { keccak256, toUtf8Bytes } from "ethers";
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
export const KNOWN_KEY_LENGTHS: Readonly<Record<string, number>> = {
  "ml-kem-768.std.nist.fips.203": 1184, // ML-KEM-768 encapsulation key
  "frodokem-1344-shake.pub.round4": 21520, // FrodoKEM-1344 public key
  "x25519.std.rfc.7748": 32,
  "hpke.std.rfc.9180": 0, // suite-dependent; see below
};

/**
 * A kind's canonical name from its id, for the *known* kinds only.
 *
 * Callers pass a `kindId` (the registry never stores the name), so validation
 * needs a way back. Unknown ids simply have no name and no length rule.
 *
 * The id is the keccak256 of the name — the same derivation the registry uses —
 * so this map is built once from the names rather than hand-maintained.
 */
const NAME_BY_ID: Readonly<Record<string, string>> = Object.fromEntries(
  Object.keys(KNOWN_KEY_LENGTHS).map((name) => [keccak256(toUtf8Bytes(name)).toLowerCase(), name]),
);

/** The bytes a hex string actually carries. */
function byteLength(hex: Hex): number {
  return hex.length <= 2 ? 0 : (hex.length - 2) / 2;
}

/** Whether `hex` is well-formed hex at all. */
function isHex(hex: unknown): hex is Hex {
  return typeof hex === "string" && /^0x[0-9a-fA-F]*$/.test(hex) && hex.length % 2 === 0;
}

/** A key kind's declared canonical name, when this layer knows it. */
export function keyKindName(kindId: Hex, names: Readonly<Record<string, string>> = NAME_BY_ID): string | undefined {
  return names[kindId.toLowerCase()];
}

/**
 * Is this member's key acceptable for sealing to?
 *
 * Returns a *decision*, never throws for a decision — the reason is returned so
 * a caller can fail the batch with a precise error (plan §3.2a: a silently
 * narrowed batch is a confidentiality bug).
 */
export type KeyVerdict =
  | { ok: true; kind: "known" | "unconstrained"; expectedBytes?: number }
  | { ok: false; reason: "not-hex" | "empty" | "wrong-length"; expectedBytes?: number; actualBytes: number };

/**
 * Validate a member key against its kind.
 *
 * `keyNames` maps `kindId -> canonical name` for kinds that have a length rule.
 * Pass the result of `knownKeyNames()` when validating against this layer's
 * defaults, or a richer map when a transport knows more kinds.
 */
export function validateMemberKey(
  member: Pick<Member, "kindId" | "pubkey">,
  keyNames: Readonly<Record<string, string>> = NAME_BY_ID,
): KeyVerdict {
  const { kindId, pubkey } = member;
  if (!isHex(pubkey)) return { ok: false, reason: "not-hex", actualBytes: 0 };
  const actualBytes = byteLength(pubkey);
  if (actualBytes === 0) return { ok: false, reason: "empty", actualBytes };

  const name = keyKindName(kindId, keyNames);
  if (name === undefined) {
    // Unknown kind: accepted, because the registry is permissionless and a new
    // kind must be usable before anyone has written a length rule for it.
    return { ok: true, kind: "unconstrained" };
  }
  const expectedBytes = KNOWN_KEY_LENGTHS[name];
  if (expectedBytes === 0) return { ok: true, kind: "known", expectedBytes }; // suite-dependent
  if (actualBytes !== expectedBytes) return { ok: false, reason: "wrong-length", expectedBytes, actualBytes };
  return { ok: true, kind: "known", expectedBytes };
}

/** The default `kindId -> name` map, for callers that only know ids. */
export function knownKeyNames(kinds: Record<string, string> = {}): Record<string, string> {
  return { ...NAME_BY_ID, ...kinds };
}

// ------------------------------------------------------------- batch sealing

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
export function validateBatch(
  plan: Pick<BatchPlan, "members" | "keyHashes">,
  keyNames: Readonly<Record<string, string>> = NAME_BY_ID,
): KeyVerdict[] {
  if (plan.members.length !== plan.keyHashes.length) {
    throw new Error("batch plan: members and keyHashes must be aligned");
  }
  return plan.members.map((m) => validateMemberKey(m, keyNames));
}

/** Whether every member key in the plan is acceptable. */
export function batchHasOnlyValidKeys(
  plan: Pick<BatchPlan, "members" | "keyHashes">,
  keyNames: Readonly<Record<string, string>> = NAME_BY_ID,
): boolean {
  return validateBatch(plan, keyNames).every((v) => v.ok);
}

// ------------------------------------------------------------------ authorship

/**
 * May `sender` write to this group?
 *
 * Mirrors the on-chain writer's check, expressed as a decision so K-2 can
 * replace it with "some current member wrote this" without changing the shape.
 * Note it takes the *membership* explicitly rather than reading it: that is the
 * public input a sender proof will attest to.
 */
export function isAuthorizedSender(
  membership: readonly Pick<Member, "account" | "kindId">[],
  sender: Pick<Member, "account" | "kindId">,
): boolean {
  return membership.some((m) => m.account === sender.account && m.kindId === sender.kindId);
}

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
export function senderProofInputs(
  groupId: Hex,
  epoch: bigint,
  batchCommitment: Hex,
  membershipRoot: Hex,
): SenderProofInputs {
  return { groupId, epoch, batchCommitment, membershipRoot };
}