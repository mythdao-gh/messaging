#!/usr/bin/env node
/**
 * Emit the conformance vectors in vectors/conformance.json.
 *
 * The vectors pin the *encoding*, not a transport: any implementation of
 * `@mythdao/messaging` must reproduce every value here. Run this after changing
 * the encoding, then commit the result — a change in these numbers is a wire
 * change and must be intentional.
 *
 *   node scripts/emit-conformance-vectors.mjs
 *
 * This imports the real implementation rather than re-deriving the encoding.
 * A second copy of the commitment calculation is exactly the drift these vectors
 * exist to catch, and it silently produced stale numbers when the envelope
 * gained `messageIndex`.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { keccak256, toUtf8Bytes } from "ethers";
import { membershipRoot, memberKeyHash, sealBatch } from "@mythdao/messaging";

const here = new URL("../vectors/conformance.json", import.meta.url);
const doc = JSON.parse(readFileSync(here, "utf8"));

// kindIds are keccak256(name), which is how the conventions pin a kind.
for (const m of doc.members) m.kindId = keccak256(toUtf8Bytes(m.kindName));

for (const batch of doc.batches) {
  const members = batch.memberIndexes.map((i) => doc.members[i]);
  const root = membershipRoot(members);
  batch.expectedMembershipRoot = root;

  const entries = members
    .map((m) => ({
      // A single-message batch: test vectors pin the envelope at its simplest.
      messageIndex: 0,
      keyHash: memberKeyHash(m),
      account: m.account,
      ciphertext: `0x${keccak256(toUtf8Bytes(`${batch.name}:${m.account}`)).slice(2)}`,
    }));

  const sealed = sealBatch(
    { groupId: batch.groupId, epoch: BigInt(batch.epoch), membershipRoot: root, nonce: BigInt(batch.nonce) },
    entries,
  );

  batch.expectedCommitment = sealed.commitment;
  batch.expectedKeyHashes = sealed.entries.map((e) => e.keyHash);

  // Order-insensitivity is a property of the root, asserted by the test.
  if (batch.memberIndexesReversed) {
    const reversed = membershipRoot(batch.memberIndexesReversed.map((i) => doc.members[i]));
    if (reversed !== root) throw new Error(`membership root is order-sensitive for "${batch.name}"`);
  }
}

writeFileSync(here, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${doc.members.length} members, ${doc.batches.length} batches to vectors/conformance.json`);