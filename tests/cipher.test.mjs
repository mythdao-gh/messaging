import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { keccak256, toUtf8Bytes } from "ethers";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  KemCipher,
  mlKem768Adapter,
  frodoKem1344Adapter,
  generateFrodoKemKeyPair,
  memberKeyHash,
  decodeKemCiphertext,
} from "@mythdao/messaging";

const ACCOUNT = `0x${"11".repeat(20)}`;
const kindId = (name) => keccak256(toUtf8Bytes(name));
const text = (s) => new TextEncoder().encode(s);

describe("KEM-backed default ciphers", () => {
  it("seals and opens ML-KEM-768 with a real NIST KEM", async () => {
    const pair = await ml_kem768.keygen();
    const member = { account: ACCOUNT, kindId: kindId(mlKem768Adapter.kindName), pubkey: `0x${Buffer.from(pair.publicKey).toString("hex")}` };
    const keyHash = memberKeyHash(member).toLowerCase();
    const cipher = new KemCipher({ secretKeys: { [keyHash]: pair.secretKey } });
    const plaintext = text("private ML-KEM message");
    const encoded = await cipher.seal(member, plaintext);
    assert.notEqual(encoded, `0x${Buffer.from(plaintext).toString("hex")}`);
    assert.deepEqual(await cipher.open(encoded), plaintext);
    const payload = decodeKemCiphertext(encoded);
    assert.equal(payload.keyHash.toLowerCase(), keyHash);
    assert.equal(payload.kemCiphertext.length, 2 + 1088 * 2);
  });

  it("rejects a tampered ML-KEM envelope rather than returning garbage", async () => {
    const pair = await ml_kem768.keygen();
    const member = { account: ACCOUNT, kindId: kindId(mlKem768Adapter.kindName), pubkey: `0x${Buffer.from(pair.publicKey).toString("hex")}` };
    const cipher = new KemCipher({ secretKeys: { [memberKeyHash(member).toLowerCase()]: pair.secretKey } });
    const encoded = await cipher.seal(member, text("authenticated"));
    const payload = decodeKemCiphertext(encoded);
    const bytes = Buffer.from(payload.ciphertext.slice(2), "hex");
    bytes[bytes.length - 1] ^= 1;
    payload.ciphertext = `0x${bytes.toString("hex")}`;
    const { encodeKemCiphertext } = await import("@mythdao/messaging");
    await assert.rejects(() => cipher.open(encodeKemCiphertext(payload)));
  });

  it("seals and opens FrodoKEM-1344 and supports mixed-KEM readers", async () => {
    const adapter = await frodoKem1344Adapter();
    const pair = await generateFrodoKemKeyPair();
    const member = { account: ACCOUNT, kindId: kindId(adapter.kindName), pubkey: `0x${Buffer.from(pair.publicKey).toString("hex")}` };
    const cipher = new KemCipher({ adapters: [adapter], secretKeys: { [memberKeyHash(member).toLowerCase()]: pair.secretKey } });
    const plaintext = text("FrodoKEM private message");
    const encoded = await cipher.seal(member, plaintext);
    assert.deepEqual(await cipher.open(encoded), plaintext);
    const payload = decodeKemCiphertext(encoded);
    assert.equal(payload.kemCiphertext.length, 2 + 21696 * 2);
    assert.equal(member.pubkey.length, 2 + 21520 * 2);
  });

  it("fails closed when no recipient secret key or adapter is available", async () => {
    const cipher = new KemCipher({ secretKeys: {} });
    const pair = await ml_kem768.keygen();
    const member = { account: ACCOUNT, kindId: kindId(mlKem768Adapter.kindName), pubkey: `0x${Buffer.from(pair.publicKey).toString("hex")}` };
    const other = new KemCipher({ secretKeys: {} });
    const encoded = await cipher.seal(member, text("not public"));
    await assert.rejects(() => other.open(encoded), /unknown key/);
    const unknown = { ...member, kindId: kindId("unknown.pub.scheme") };
    await assert.rejects(() => cipher.seal(unknown, text("x")), /no KEM adapter/);
  });
});
