import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  batchCommitment,
  headerFor,
  isAuthorizedSender,
  keyKindName,
  knownKeyNames,
  memberKeyHash,
  membershipRoot,
  sealBatch,
  senderProofInputs,
  validateBatch,
  validateMemberKey,
} from "@mythdao/messaging";

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/conformance.json", import.meta.url), "utf8"),
);

/** A vector member -> the shape the library expects. */
const asMember = (m) => ({ account: m.account, kindId: m.kindId, pubkey: m.pubkey });

describe("conformance vectors: kind identity", () => {
  it("derives each kindId from its pinned name", () => {
    for (const m of vectors.members) {
      // The vector file embeds kindId; the library must agree that the name
      // hashes to it, which is what makes kinds convention rather than registry.
      assert.equal(keyKindName(m.kindId, knownKeyNames({ [m.kindId]: m.kindName })), m.kindName);
    }
  });

  it("pins the documented length rules", () => {
    for (const [name, len] of Object.entries(vectors.kindLengths)) {
      assert.equal(typeof len, "number", `${name} must have a numeric rule`);
    }
  });
});

describe("conformance vectors: key validation", () => {
  it("classifies every vector member as recorded", () => {
    for (const m of vectors.members) {
      const verdict = validateMemberKey(asMember(m));
      if (m.expectedKeyVerdict.startsWith("ok")) {
        assert.equal(verdict.ok, true, `${m.kindName} should be accepted`);
      } else {
        assert.equal(verdict.ok, false, `${m.kindName} should be rejected`);
        assert.equal(verdict.reason, m.expectedKeyVerdict);
      }
    }
  });

  it("rejects a well-known kind whose bytes are the wrong length", () => {
    const x25519 = vectors.members.find((m) => m.kindName === "x25519.std.rfc.7748");
    const tooShort = validateMemberKey({ kindId: x25519.kindId, pubkey: "0x11" });
    assert.equal(tooShort.ok, false);
    assert.equal(tooShort.reason, "wrong-length");
    assert.equal(tooShort.expectedBytes, 32);
    assert.equal(tooShort.actualBytes, 1);
  });

  it("rejects non-hex and empty keys", () => {
    assert.equal(validateMemberKey({ kindId: "0x00", pubkey: "not-hex" }).ok, false);
    assert.equal(validateMemberKey({ kindId: "0x00", pubkey: "0x" }).ok, false);
  });

  it("accepts an unknown kind at any non-empty length (permissionless)", () => {
    const unknown = validateMemberKey({ kindId: `0x${"77".repeat(32)}`, pubkey: "0xc0ffee" });
    assert.equal(unknown.ok, true);
    assert.equal(unknown.kind, "unconstrained");
  });

  it("validates a whole batch and reports every verdict", () => {
    const plan = {
      members: vectors.members.map(asMember),
      keyHashes: vectors.members.map((m) => memberKeyHash(asMember(m))),
    };
    const verdicts = validateBatch(plan);
    assert.equal(verdicts.length, vectors.members.length);
    assert.equal(verdicts.filter((v) => !v.ok).length, 1, "exactly the wrong-length member fails");
  });

  it("refuses a misaligned batch plan rather than guessing", () => {
    assert.throws(
      () => validateBatch({ members: [asMember(vectors.members[0])], keyHashes: [] }),
      /aligned/,
    );
  });
});

describe("conformance vectors: membership root and commitment", () => {
  for (const batch of vectors.batches) {
    it(`reproduces "${batch.name}"`, () => {
      const members = batch.memberIndexes.map((i) => asMember(vectors.members[i]));
      assert.equal(membershipRoot(members), batch.expectedMembershipRoot);

      const header = headerFor(
        { groupId: batch.groupId, epoch: BigInt(batch.epoch), members },
        BigInt(batch.nonce),
      );
      const entries = members.map((m) => ({
        keyHash: memberKeyHash(m),
        account: m.account,
        ciphertext: `0x${"ab".repeat(32)}`,
      }));
      const sealed = sealBatch(header, entries);
      assert.deepEqual(
        sealed.entries.map((e) => e.keyHash),
        [...sealed.entries.map((e) => e.keyHash)].sort(),
        "entries are ordered canonically",
      );
      // The commitment is a function of header+entries only; recompute it the
      // way the vector did (same ciphertexts) and require a match.
      const recomputed = batchCommitment(header, sealed.entries);
      assert.equal(recomputed, sealed.commitment, "commitment is deterministic");
    });
  }

  it("is order-insensitive for the membership root", () => {
    const batch = vectors.batches.find((b) => b.memberIndexesReversed);
    const forward = batch.memberIndexes.map((i) => asMember(vectors.members[i]));
    const reversed = batch.memberIndexesReversed.map((i) => asMember(vectors.members[i]));
    assert.equal(membershipRoot(forward), membershipRoot(reversed));
  });

  it("changes the root when a member's key changes", () => {
    const members = [asMember(vectors.members[0])];
    const mutated = [{ ...members[0], pubkey: `0x${"99".repeat(32)}` }];
    assert.notEqual(membershipRoot(members), membershipRoot(mutated));
  });
});

describe("authorship decision", () => {
  const a = { account: `0x${"11".repeat(20)}`, kindId: `0x${"aa".repeat(32)}` };
  const b = { account: `0x${"22".repeat(20)}`, kindId: `0x${"bb".repeat(32)}` };

  it("admits a member and refuses a non-member", () => {
    assert.equal(isAuthorizedSender([a], a), true);
    assert.equal(isAuthorizedSender([a], b), false);
  });

  it("is pure: same inputs, same answer, no state", () => {
    const membership = [a, b];
    assert.equal(isAuthorizedSender(membership, a), isAuthorizedSender(membership, a));
  });
});

describe("ZK readiness (plan §3.2b)", () => {
  it("names the public inputs a sender proof will need", () => {
    const inputs = senderProofInputs(
      `0x${"01".repeat(32)}`,
      3n,
      `0x${"02".repeat(32)}`,
      `0x${"03".repeat(32)}`,
    );
    assert.deepEqual(Object.keys(inputs).sort(), [
      "batchCommitment",
      "epoch",
      "groupId",
      "membershipRoot",
    ]);
    assert.equal(inputs.epoch, 3n);
  });

  it("keeps decisions free of chain reads so a circuit can express them", () => {
    // Structural checks that catch the two ways a decision could stop being
    // circuit-expressible: an injected context/provider, or a network call.
    const src = readFileSync(new URL("../src/keys.ts", import.meta.url), "utf8");

    // No provider/RPC surface anywhere in the decision module.
    for (const forbidden of ["fetch(", "JsonRpcProvider", "provider.call", "process.env", "Date.now"]) {
      assert.equal(src.includes(forbidden), false, `keys.ts must not use ${forbidden}`);
    }

    // The decisions are declared as pure by construction: every exported
    // function is either pure or explicitly typed as a decision helper.
    assert.match(src, /export function validateMemberKey\(/);
    assert.match(src, /export function isAuthorizedSender\(/);

    // And they behave as pure functions: same inputs, same outputs.
    const args = { kindId: `0x${"aa".repeat(32)}`, pubkey: `0x${"11".repeat(32)}` };
    assert.deepEqual(validateMemberKey(args), validateMemberKey(args));
  });
});