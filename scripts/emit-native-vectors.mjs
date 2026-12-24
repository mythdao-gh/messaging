import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { keccak256, toUtf8Bytes } from "ethers";
import { KemCipher, deriveGroupKey, groupKeyCommitment, memberKeyHash } from "@mythdao/messaging";

const member = {
  account: `0x${"11".repeat(20)}`,
  kindId: keccak256(toUtf8Bytes("ml-kem-768.std.nist.fips.203")),
  pubkey: `0x${"22".repeat(1184)}`,
};
const seed = new Uint8Array(64).fill(1);
const pair = await ml_kem768.keygen(seed);
member.pubkey = `0x${Buffer.from(pair.publicKey).toString("hex")}`;
const keyHash = memberKeyHash(member).toLowerCase();
const cipher = new KemCipher({
  secretKeys: { [keyHash]: pair.secretKey },
  randomBytes: (length) => new Uint8Array(length).fill(3),
});
const plaintext = new TextEncoder().encode("native ML-KEM vector");
const envelope = await cipher.seal(member, plaintext);
console.log(JSON.stringify({
  member,
  keyHash,
  secretKey: `0x${Buffer.from(pair.secretKey).toString("hex")}`,
  plaintext: `0x${Buffer.from(plaintext).toString("hex")}`,
  envelope,
  group: `0x${"44".repeat(32)}`,
  groupSeed: `0x${"55".repeat(32)}`,
  groupKey: deriveGroupKey(`0x${"44".repeat(32)}`, 7n, `0x${"55".repeat(32)}`),
  groupKeyCommitment: groupKeyCommitment(deriveGroupKey(`0x${"44".repeat(32)}`, 7n, `0x${"55".repeat(32)}`)),
}, null, 2));
