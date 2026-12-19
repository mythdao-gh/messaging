/**
 * Recipient resolution through `KeyRegistry` (plan §3.2a, §5 M-2).
 *
 * The point of these tests is the fail-closed rule: a sender must not seal to a
 * key it has not re-read from the registry, because a stored key hash says
 * nothing about whether the key is still active or is even the right size for
 * its kind. Dropping a bad recipient would produce a batch that commits while
 * delivering to fewer people than the member set says.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { AbiCoder, keccak256, toUtf8Bytes } from "ethers";
import { RecipientResolutionError, resolveBatch } from "@mythdao/messaging";

const coder = AbiCoder.defaultAbiCoder();
const X25519 = keccak256(toUtf8Bytes("x25519.std.rfc.7748"));
const MLKEM = keccak256(toUtf8Bytes("ml-kem-768.std.nist.fips.203"));

const account = (n) => `0x${n.toString(16).padStart(40, "0")}`;
// `len` is a byte count; each byte is two hex chars.
const hex = (byte, len) => `0x${byte.repeat(len)}`;

/** A stub registry: account -> keys, newest first. */
function registry(byAccount) {
  return {
    async recipientKeys(addr) {
      const keys = byAccount[addr.toLowerCase()];
      if (keys === undefined) throw new Error("registry unavailable");
      return keys;
    },
  };
}

const member = (n, kindId = X25519) => ({ account: account(n), kindId });

const key = (addr, { kindId = X25519, pubkey = hex("aa", 32), revoked = false } = {}) => ({
  keyHash: keccak256(coder.encode(["bytes32", "bytes"], [kindId, pubkey])),
  account: addr,
  kindId,
  pubkey,
  revoked,
});

describe("resolveBatch", () => {
  it("resolves the current key of each member", async () => {
    const a = account(1);
    const b = account(2);
    const reg = registry({
      [a]: [key(a, { pubkey: hex("11", 32) })],
      [b]: [key(b, { pubkey: hex("22", 32) })],
    });
    const out = await resolveBatch([member(1), member(2)], reg);
    assert.equal(out.length, 2);
    assert.equal(out[0].pubkey, hex("11", 32));
    assert.equal(out[1].pubkey, hex("22", 32));
  });

  it("takes the newest unrevoked key of the expected kind", async () => {
    const a = account(1);
    const newest = key(a, { pubkey: hex("33", 32) });
    const older = key(a, { pubkey: hex("11", 32) });
    // recipientKeys is newest-first, so the first usable entry wins.
    const out = await resolveBatch([member(1)], registry({ [a]: [newest, older] }));
    assert.equal(out[0].pubkey, hex("33", 32));
  });

  it("skips a revoked key in favour of an older active one", async () => {
    const a = account(1);
    const revoked = key(a, { pubkey: hex("33", 32), revoked: true });
    const active = key(a, { pubkey: hex("11", 32) });
    const out = await resolveBatch([member(1)], registry({ [a]: [revoked, active] }));
    assert.equal(out[0].pubkey, hex("11", 32), "a revoked key must never be sealed to");
  });

  it("refuses when every key of the expected kind is revoked", async () => {
    const a = account(1);
    const reg = registry({ [a]: [key(a, { revoked: true })] });
    await assert.rejects(() => resolveBatch([member(1)], reg), (e) => {
      assert.ok(e instanceof RecipientResolutionError);
      assert.match(e.message, /no active key of the expected kind/);
      return true;
    });
  });

  it("refuses when a member has published no keys", async () => {
    const a = account(1);
    await assert.rejects(() => resolveBatch([member(1)], registry({ [a]: [] })), /no keys published/);
  });

  it("does not accept a key of a different kind under the same account", async () => {
    // A group declares the kind it speaks. Silently switching kind would move the
    // group to a different security parameter set without anyone agreeing.
    const a = account(1);
    const reg = registry({ [a]: [key(a, { kindId: MLKEM, pubkey: hex("44", 1184) })] });
    await assert.rejects(() => resolveBatch([member(1, X25519)], reg), /no active key of the expected kind/);
  });

  it("refuses a key whose length is wrong for its known kind", async () => {
    const a = account(1);
    // x25519 keys are 32 bytes; this one is 16.
    const reg = registry({ [a]: [key(a, { pubkey: hex("aa", 16) })] });
    await assert.rejects(() => resolveBatch([member(1)], reg), /invalid key material/);
  });

  it("accepts a key of an unconstrained kind (permissionless registry)", async () => {
    const a = account(1);
    const novel = keccak256(toUtf8Bytes("my-scheme.ar.abc123"));
    const out = await resolveBatch([member(1, novel)], registry({ [a]: [key(a, { kindId: novel, pubkey: hex("aa", 77) })] }));
    assert.equal(out.length, 1);
  });

  it("reports every failure at once rather than the first", async () => {
    const a = account(1);
    const b = account(2);
    const reg = registry({ [a]: [], [b]: [key(b, { revoked: true })] });
    await assert.rejects(() => resolveBatch([member(1), member(2)], reg), (e) => {
      assert.equal(e.failures.length, 2, "both broken recipients are listed");
      return true;
    });
  });

  it("refuses the whole batch when one recipient is unusable", async () => {
    // The fail-closed rule: 2 good recipients and 1 bad must not yield 2 entries.
    const reg = registry({
      [account(1)]: [key(account(1))],
      [account(2)]: [],
      [account(3)]: [key(account(3))],
    });
    await assert.rejects(
      () => resolveBatch([member(1), member(2), member(3)], reg),
      /1 of 3 recipient keys are unusable/,
    );
  });

  it("surfaces a registry read failure as a per-member reason", async () => {
    await assert.rejects(() => resolveBatch([member(9)], registry({})), /registry read failed/);
  });
});