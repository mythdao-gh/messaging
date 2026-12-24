/**
 * FrodoKEM-1344 adapter for `KemCipher`.
 *
 * Uses the published `pqc_core` WASM implementation. It is explicitly a
 * development/integration default, not a claim of production audit: upstream
 * documents its Lean/Kani properties and reference-vector coverage but says the
 * code has not been independently audited.
 *
 * Cost is intentional and visible: 21,520-byte public keys and 21,696-byte KEM
 * ciphertexts, versus 1,184 and 1,088 for ML-KEM-768. Batched on-chain use must
 * budget calldata accordingly.
 */
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { loadPqcWasm, type PqcWasmInstance } from "@agnt-gg/pqc-wasm";
import type { KemAdapter } from "./cipher.js";

export const FRODO_KEM_1344_KIND = "frodokem-1344-shake.pub.round4";

let instance: Promise<PqcWasmInstance> | undefined;

async function frodoInstance(): Promise<PqcWasmInstance> {
  instance ??= (async () => {
    const require = createRequire(import.meta.url);
    const wasmPath = require.resolve("@agnt-gg/pqc-wasm/pqc_core.wasm");
    return loadPqcWasm(await readFile(wasmPath));
  })();
  return instance;
}

export async function frodoKem1344Adapter(): Promise<KemAdapter> {
  const wasm = await frodoInstance();
  return {
    kindName: FRODO_KEM_1344_KIND,
    publicKeyBytes: 21_520,
    async encapsulate(publicKey) {
      return wasm.frodokem1344Encaps(publicKey);
    },
    async decapsulate(ciphertext, secretKey) {
      return wasm.frodokem1344Decaps(ciphertext, secretKey);
    },
  };
}

/** Generate a real FrodoKEM key pair for the cipher's key store. */
export async function generateFrodoKemKeyPair(seed?: Uint8Array) {
  const wasm = await frodoInstance();
  return wasm.frodokem1344Keygen(seed);
}
