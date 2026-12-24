import type { KemAdapter } from "./cipher.js";
export declare const FRODO_KEM_1344_KIND = "frodokem-1344-shake.pub.round4";
export declare function frodoKem1344Adapter(): Promise<KemAdapter>;
/** Generate a real FrodoKEM key pair for the cipher's key store. */
export declare function generateFrodoKemKeyPair(seed?: Uint8Array): Promise<import("@agnt-gg/pqc-wasm").KeyPair>;
