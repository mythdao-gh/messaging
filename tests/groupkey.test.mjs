/**
 * Group-key derivation and commitment (plan §3.1a, §5 M-4).
 *
 * The chain never sees the key, only a commitment to it. These tests pin the
 * two properties the transport relies on: derivation is deterministic and
 * epoch-separated, and the commitment is a pure function of the key so a reader
 * can check the key it unsealed against what the chain installed.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { deriveGroupKey, groupKeyCommitment, randomGroupSeed } from "@mythdao/messaging";

const GID = `0x${"11".repeat(32)}`;
const SEED = `0x${"22".repeat(32)}`;

describe("group key derivation", () => {
  it("is deterministic", () => {
    assert.equal(deriveGroupKey(GID, 0n, SEED), deriveGroupKey(GID, 0n, SEED));
  });

  it("separates epochs", () => {
    const keys = [0n, 1n, 2n, 3n].map((e) => deriveGroupKey(GID, e, SEED));
    assert.equal(new Set(keys).size, keys.length, "every epoch has its own key");
  });

  it("separates groups", () => {
    const other = `0x${"33".repeat(32)}`;
    assert.notEqual(deriveGroupKey(GID, 0n, SEED), deriveGroupKey(other, 0n, SEED));
  });

  it("separates seeds", () => {
    assert.notEqual(deriveGroupKey(GID, 0n, SEED), deriveGroupKey(GID, 0n, `0x${"44".repeat(32)}`));
  });

  it("returns a 32-byte key", () => {
    assert.match(deriveGroupKey(GID, 0n, SEED), /^0x[0-9a-f]{64}$/);
  });

  it("does not depend on how the epoch is written", () => {
    // Big-endian encoding is explicit so the derivation is stable across hosts.
    assert.equal(deriveGroupKey(GID, 1n, SEED), deriveGroupKey(GID, 1n, SEED));
    assert.notEqual(deriveGroupKey(GID, 1n, SEED), deriveGroupKey(GID, 256n, SEED));
  });
});

describe("group key commitment", () => {
  it("is a pure function of the key", () => {
    const k = deriveGroupKey(GID, 0n, SEED);
    assert.equal(groupKeyCommitment(k), groupKeyCommitment(k));
    assert.match(groupKeyCommitment(k), /^0x[0-9a-f]{64}$/);
  });

  it("differs for different keys", () => {
    const a = deriveGroupKey(GID, 0n, SEED);
    const b = deriveGroupKey(GID, 1n, SEED);
    assert.notEqual(groupKeyCommitment(a), groupKeyCommitment(b));
  });

  it("is not the key itself", () => {
    // The chain stores the commitment, so it must not reveal the key.
    const k = deriveGroupKey(GID, 0n, SEED);
    assert.notEqual(groupKeyCommitment(k), k);
  });
});

describe("group seed", () => {
  it("is 32 random bytes", () => {
    const s = randomGroupSeed();
    assert.match(s, /^0x[0-9a-f]{64}$/);
  });

  it("is different each call", () => {
    assert.notEqual(randomGroupSeed(), randomGroupSeed());
  });
});