// Emit a FrodoKEM-1344 native cipher vector using the reference TypeScript WASM
// implementation, mirroring scripts/emit-native-vectors.mjs for ML-KEM.
import { readFile, writeFile } from "node:fs/promises";
import { keccak256, toUtf8Bytes } from "ethers";
import { createDefaultKemCipher, memberKeyHash } from "@mythdao/messaging";

const wasmPath = new URL("../node_modules/@agnt-gg/pqc-wasm/dist/pqc_core.wasm", import.meta.url);
const wasm = await readFile(wasmPath);

const pair = await (async () => {
  const { loadPqcWasm } = await import("@agnt-gg/pqc-wasm");
  const instance = await loadPqcWasm(wasm);
  return instance.frodokem1344Keygen();
})();

const member = {
  account: `0x${"11".repeat(20)}`,
  kindId: keccak256(toUtf8Bytes("frodokem-1344-shake.pub.round4")),
  pubkey: `0x${Buffer.from(pair.publicKey).toString("hex")}`,
};
const keyHash = memberKeyHash(member).toLowerCase();
const cipher = await createDefaultKemCipher({
  secretKeys: { [keyHash]: pair.secretKey },
  randomBytes: (length) => new Uint8Array(length).fill(3),
});
const plaintext = new TextEncoder().encode("native FrodoKEM vector");
const envelope = await cipher.seal(member, plaintext);

await writeFile(
  new URL("../vectors/native-cipher-frodo.json", import.meta.url),
  `${JSON.stringify({
    member,
    keyHash,
    secretKey: `0x${Buffer.from(pair.secretKey).toString("hex")}`,
    plaintext: `0x${Buffer.from(plaintext).toString("hex")}`,
    envelope,
  }, null, 2)}\n`,
);
console.log("wrote vectors/native-cipher-frodo.json");
