/**
 * KEM-backed message ciphers (ML-KEM and FrodoKEM).
 *
 * A KEM only establishes a shared secret; it does not encrypt arbitrary message
 * bytes. This module implements the full construction: KEM -> HKDF-SHA256 ->
 * XChaCha20-Poly1305, with a self-describing, authenticated envelope. A reader
 * configured with its own secret keys can open mixed ML-KEM/FrodoKEM batches
 * without knowing in advance which member's ciphertext it received.
 *
 * Ciphertexts are bound to the recipient's registry key hash and KEM kind, so a
 * swapped or truncated entry is rejected instead of producing garbage plaintext.
 * The recipient's private key is never passed to the transport or the chain.
 */
import { keccak256, AbiCoder, toUtf8Bytes, getBytes, concat, hexlify } from "ethers";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { memberKeyHash } from "./batch.js";
export const ML_KEM_768_KIND = "ml-kem-768.std.nist.fips.203";
export const FRODO_KEM_1344_SHAKE_KIND = "frodokem-1344-shake.pub.round4";
export const mlKem768Adapter = {
    kindName: ML_KEM_768_KIND,
    publicKeyBytes: ml_kem768.lengths.publicKey,
    async encapsulate(publicKey) {
        const { cipherText: ciphertext, sharedSecret } = await ml_kem768.encapsulate(publicKey);
        return { ciphertext, sharedSecret };
    },
    async decapsulate(ciphertext, secretKey) {
        return ml_kem768.decapsulate(ciphertext, secretKey);
    },
};
/** ML-KEM-768 is available synchronously; other KEMs are added explicitly. */
export function defaultKemAdapters(extra = []) {
    return [mlKem768Adapter, ...extra];
}
/**
 * Construct the production cipher defaults: ML-KEM-768 plus FrodoKEM-1344.
 *
 * Async because FrodoKEM's hermetic WASM is loaded once and shared. Plaintext is
 * never a fallback. `secretKeys` are keyed by recipient registry key hash.
 */
export async function createDefaultKemCipher(opts) {
    const { frodoKem1344Adapter } = await import("./cipher-frodo.js");
    return new KemCipher({ ...opts, adapters: [mlKem768Adapter, await frodoKem1344Adapter()] });
}
const abi = AbiCoder.defaultAbiCoder();
/**
 * A transport-ready cipher backed by one or more post-quantum KEMs.
 *
 * `seal` only needs a recipient's public key. `open` selects the key by the
 * authenticated key hash. There is deliberately no plaintext fallback.
 */
export class KemCipher {
    #adapters = new Map();
    #secretKeys;
    #randomBytes;
    constructor(opts) {
        for (const adapter of opts.adapters ?? defaultKemAdapters()) {
            const id = keccak256(toUtf8Bytes(adapter.kindName)).toLowerCase();
            this.#adapters.set(id, adapter);
        }
        this.#secretKeys = opts.secretKeys;
        this.#randomBytes = opts.randomBytes ?? ((length) => crypto.getRandomValues(new Uint8Array(length)));
    }
    get kindNames() {
        return [...this.#adapters.values()].map((a) => a.kindName);
    }
    async seal(to, plaintext) {
        const adapter = this.#adapters.get(to.kindId.toLowerCase());
        if (!adapter)
            throw new Error(`no KEM adapter for kind ${to.kindId}`);
        if (getBytes(to.pubkey).length !== adapter.publicKeyBytes) {
            throw new Error(`public key for ${to.account} has the wrong size for ${adapter.kindName}`);
        }
        const keyHash = memberKeyHash(to);
        const encapsulated = await adapter.encapsulate(getBytes(to.pubkey));
        const nonce = this.#randomBytes(24);
        const symmetricKey = deriveMessageKey(encapsulated.sharedSecret, keyHash, encapsulated.ciphertext, nonce);
        const ciphertext = xchacha20poly1305(symmetricKey, nonce).encrypt(plaintext);
        return encodeKemCiphertext({
            version: 1,
            kindId: to.kindId,
            keyHash,
            kemCiphertext: hexlify(encapsulated.ciphertext),
            nonce: hexlify(nonce),
            ciphertext: hexlify(ciphertext),
        });
    }
    async open(encoded) {
        const payload = decodeKemCiphertext(encoded);
        const adapter = this.#adapters.get(payload.kindId.toLowerCase());
        if (!adapter)
            throw new Error(`no KEM adapter for kind ${payload.kindId}`);
        const secretKey = this.#secretKeys[payload.keyHash.toLowerCase()];
        if (!secretKey)
            throw new Error(`ciphertext is addressed to an unknown key ${payload.keyHash}`);
        const sharedSecret = await adapter.decapsulate(getBytes(payload.kemCiphertext), secretKey);
        const symmetricKey = deriveMessageKey(sharedSecret, payload.keyHash, getBytes(payload.kemCiphertext), getBytes(payload.nonce));
        return xchacha20poly1305(symmetricKey, getBytes(payload.nonce)).decrypt(getBytes(payload.ciphertext));
    }
}
/** RFC 5869 HKDF-SHA256, with explicit KEM/recipient domain separation. */
function deriveMessageKey(sharedSecret, keyHash, kemCiphertext, nonce) {
    const salt = getBytes(keccak256(concat([toUtf8Bytes("mythdao.kem-salt.v1"), getBytes(keyHash), kemCiphertext])));
    const prk = hmac(sha256, salt, sharedSecret);
    const info = getBytes(concat([toUtf8Bytes("mythdao.xchacha20-poly1305.v1"), nonce]));
    // 32 bytes is exactly one SHA-256 output block, so RFC 5869 needs one block.
    return hmac(sha256, prk, concatBytes(info, new Uint8Array([1])));
}
function concatBytes(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}
export function encodeKemCiphertext(payload) {
    return abi.encode(["tuple(uint8,bytes32,bytes32,bytes,bytes,bytes)"], [[payload.version, payload.kindId, payload.keyHash, payload.kemCiphertext, payload.nonce, payload.ciphertext]]);
}
export function decodeKemCiphertext(encoded) {
    const decoded = abi.decode(["tuple(uint8,bytes32,bytes32,bytes,bytes,bytes)"], encoded)[0];
    return {
        version: Number(decoded[0]),
        kindId: decoded[1],
        keyHash: decoded[2],
        kemCiphertext: decoded[3],
        nonce: decoded[4],
        ciphertext: decoded[5],
    };
}
