import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import fs from "node:fs";
const which = process.argv[2];
if (!["a", "b"].includes(which)) throw new Error("usage: emit-test-keypair.mjs a|b");
const seed = new Uint8Array(64).fill(which === "a" ? 1 : 2);
const pair = await ml_kem768.keygen(seed);
fs.writeFileSync(new URL(`../rust/myth-messaging-ethereum/tests/vector-${which}-public.txt`, import.meta.url), Buffer.from(pair.publicKey).toString("hex"));
fs.writeFileSync(new URL(`../rust/myth-messaging-ethereum/tests/vector-${which}-secret.txt`, import.meta.url), Buffer.from(pair.secretKey).toString("hex"));
