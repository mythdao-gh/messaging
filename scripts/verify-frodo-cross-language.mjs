// Run a Rust fixture binary that emits a FrodoKEM envelope, then open it in TypeScript.
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createDefaultKemCipher, memberKeyHash } from "@mythdao/messaging";
import { keccak256, toUtf8Bytes } from "ethers";

const out = execSync("cargo run --quiet --manifest-path rust/Cargo.toml --features myth-messaging/crypto -p myth-messaging --bin emit-frodo-envelope", { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8", env: { ...process.env } });
const fixture = JSON.parse(out);

const member = {
  account: fixture.member.account,
  kindId: keccak256(toUtf8Bytes("frodokem-1344-shake.pub.round4")),
  pubkey: fixture.member.pubkey,
};
const keyHash = memberKeyHash(member).toLowerCase();
if (keyHash !== fixture.keyHash) throw new Error(`keyHash mismatch: ${keyHash} vs ${fixture.keyHash}`);
const sk = Uint8Array.from(Buffer.from(fixture.secretKey.slice(2), "hex"));
const cipher = await createDefaultKemCipher({ secretKeys: { [keyHash]: sk } });
const plaintext = await cipher.open(fixture.envelope);
const expected = Buffer.from(fixture.plaintext.slice(2), "hex").toString("utf8");
const got = Buffer.from(plaintext).toString("utf8");
if (got !== expected) throw new Error(`plaintext mismatch: ${got}`);
console.log("typescript opened the rust frodo envelope:", expected);
