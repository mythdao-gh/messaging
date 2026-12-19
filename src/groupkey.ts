/**
 * Group-key distribution (plan §3.1a, §5 M-4).
 *
 * The Ethereum transport carries its own group key so a group works without MLS
 * on the other side. The design follows from one fact: **the group key is
 * secret**, so the chain cannot store it. What the chain stores is a
 * *commitment* to it, per epoch, and the key itself is distributed the same way
 * messages are — sealed per member under each member's `KeyRegistry` key, in a
 * batched envelope.
 *
 * That gives three separate jobs, and this module owns the two that are pure:
 *
 * - **Make** the next key, deterministically from material the rotater can
 *   reproduce (`deriveGroupKey`), so a member that missed an epoch can be given
 *   a small seed rather than a chain of keys.
 * - **Commit** to it (`groupKeyCommitment`), which is all the chain sees.
 * - Seal and open are the transport's `seal`/`open` callbacks, unchanged — the
 *   group key rides through exactly the same path as a message, so there is no
 *   second mechanism to secure (plan §3.1a).
 *
 * ## What this does not buy
 *
 * This is `SenderKey`-shaped, not a ratchet. A member that has held a key keeps
 * it: there is no forward secrecy within an epoch and no post-compromise
 * security. Rotating on every membership change bounds the damage to "a removed
 * member can read what was sent before they left", which is the property the
 * contract now enforces by refusing a membership change that does not rotate.
 * A deployment that needs more uses the MLS transport (plan §3.4).
 */
import { keccak256, toUtf8Bytes, concat, getBytes } from "ethers";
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
export function deriveGroupKey(groupId: Hex, epoch: bigint, seed: Hex): Hex {
  return keccak256(
    concat([toUtf8Bytes("mythdao.group-key.v1"), getBytes(groupId), toBigEndian(epoch), getBytes(seed)]),
  ) as Hex;
}

/**
 * The commitment the chain stores for a group key.
 *
 * The chain never learns the key, only that a specific value was installed for
 * an epoch. A reader compares its own key against it: a mismatch means the key
 * it holds is not the current one, which is how a member detects it missed a
 * rotation without trusting a message.
 */
export function groupKeyCommitment(groupKey: Hex): Hex {
  return keccak256(concat([toUtf8Bytes("mythdao.group-key-commitment.v1"), getBytes(groupKey)])) as Hex;
}

/** A fresh random seed for a group. 32 bytes, matching the commitment. */
export function randomGroupSeed(cryptoObj: { getRandomValues(a: Uint8Array): Uint8Array } = globalThis.crypto): Hex {
  const bytes = new Uint8Array(32);
  cryptoObj.getRandomValues(bytes);
  return `0x${[...bytes].map((b) => b.toString(16).padStart(2, "0")).join("")}` as Hex;
}

/** Big-endian 8-byte epoch, so the derivation does not depend on host width. */
function toBigEndian(n: bigint): Uint8Array {
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}