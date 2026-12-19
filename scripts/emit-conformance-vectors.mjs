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
 */
import { readFileSync, writeFileSync } from "node:fs";
import { AbiCoder, keccak256, toUtf8Bytes } from "ethers";

const here = new URL("../vectors/conformance.json", import.meta.url);
const doc = JSON.parse(readFileSync(here, "utf8"));
const coder = AbiCoder.defaultAbiCoder();

/** A member's registry key hash (matches contract-api's keyHashOf). */
const keyHashOf = (kindId, pubkey) => keccak256(coder.encode(["bytes32", "bytes"], [kindId, pubkey]));

/** Canonical membership root: sort the leaf hashes, then hash the list. */
const membershipRoot = (members) => {
  const leaves = members
    .map((m) => keccak256(coder.encode(["address", "bytes32", "bytes"], [m.account, m.kindId, m.pubkey])))
    .sort();
  return keccak256(coder.encode(["bytes32[]"], [leaves]));
};

const commitment = (header, entries) =>
  keccak256(
    coder.encode(
      ["bytes32", "uint256", "bytes32", "uint256", "tuple(bytes32,address,bytes)[]"],
      [
        header.groupId,
        header.epoch,
        header.membershipRoot,
        header.nonce,
        entries.map((e) => [e.keyHash, e.account, e.ciphertext]),
      ],
    ),
  );

// kindIds are keccak256(name).
for (const m of doc.members) m.kindId = keccak256(toUtf8Bytes(m.kindName));

for (const batch of doc.batches) {
  const members = batch.memberIndexes.map((i) => doc.members[i]);
  const root = membershipRoot(members);
  batch.expectedMembershipRoot = root;

  const entries = members
    .map((m) => ({
      keyHash: keyHashOf(m.kindId, m.pubkey),
      account: m.account,
      ciphertext: `0x${keccak256(toUtf8Bytes(`${batch.name}:${m.account}`)).slice(2)}`,
    }))
    .sort((a, b) => (a.keyHash < b.keyHash ? -1 : 1));

  batch.expectedCommitment = commitment(
    { groupId: batch.groupId, epoch: batch.epoch, membershipRoot: root, nonce: batch.nonce },
    entries,
  );
  batch.expectedKeyHashes = entries.map((e) => e.keyHash);

  // Order-insensitivity is a property of the root, asserted by the test.
  if (batch.memberIndexesReversed) {
    const reversed = membershipRoot(batch.memberIndexesReversed.map((i) => doc.members[i]));
    if (reversed !== root) throw new Error(`membership root is order-sensitive for "${batch.name}"`);
  }
}

writeFileSync(here, `${JSON.stringify(doc, null, 2)}\n`);
console.log(`wrote ${doc.members.length} members, ${doc.batches.length} batches to vectors/conformance.json`);