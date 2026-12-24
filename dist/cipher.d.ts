import type { Address, Hex } from "@mythdao/contract-api";
export declare const ML_KEM_768_KIND = "ml-kem-768.std.nist.fips.203";
export declare const FRODO_KEM_1344_SHAKE_KIND = "frodokem-1344-shake.pub.round4";
/** The callbacks a KEM needs to provide. No private key is required to seal. */
export interface KemAdapter {
    readonly kindName: string;
    readonly publicKeyBytes: number;
    encapsulate(publicKey: Uint8Array): Promise<{
        ciphertext: Uint8Array;
        sharedSecret: Uint8Array;
    }>;
    decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>;
}
export declare const mlKem768Adapter: KemAdapter;
export interface KemCipherOptions {
    /** Additional adapters. ML-KEM-768 is always available. */
    adapters?: readonly KemAdapter[];
    /** Keys this reader can open with, keyed by registry key hash. */
    secretKeys: Readonly<Record<string, Uint8Array>>;
    randomBytes?: (length: number) => Uint8Array;
}
/** ML-KEM-768 is available synchronously; other KEMs are added explicitly. */
export declare function defaultKemAdapters(extra?: readonly KemAdapter[]): KemAdapter[];
/**
 * Construct the production cipher defaults: ML-KEM-768 plus FrodoKEM-1344.
 *
 * Async because FrodoKEM's hermetic WASM is loaded once and shared. Plaintext is
 * never a fallback. `secretKeys` are keyed by recipient registry key hash.
 */
export declare function createDefaultKemCipher(opts: Omit<KemCipherOptions, "adapters">): Promise<KemCipher>;
/** One complete, self-describing encrypted payload. */
export interface KemCiphertext {
    version: 1;
    kindId: Hex;
    keyHash: Hex;
    kemCiphertext: Hex;
    nonce: Hex;
    ciphertext: Hex;
}
/**
 * A transport-ready cipher backed by one or more post-quantum KEMs.
 *
 * `seal` only needs a recipient's public key. `open` selects the key by the
 * authenticated key hash. There is deliberately no plaintext fallback.
 */
export declare class KemCipher {
    #private;
    constructor(opts: KemCipherOptions);
    get kindNames(): string[];
    seal(to: {
        account: Address;
        kindId: Hex;
        pubkey: Hex;
    }, plaintext: Uint8Array): Promise<Hex>;
    open(encoded: Hex): Promise<Uint8Array>;
}
export declare function encodeKemCiphertext(payload: KemCiphertext): Hex;
export declare function decodeKemCiphertext(encoded: Hex): KemCiphertext;
