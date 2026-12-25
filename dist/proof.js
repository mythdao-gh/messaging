import { keccak256 } from "ethers";
/** The exact committed byte length: 32 + 8 + 32 + 32 + 1. */
export const BATCH_STATEMENT_BYTES = 105;
/**
 * Serialize a statement into the exact bytes the guest commits.
 *
 * This is the encoding Ziren's serializer produces for the guest's five
 * `commit` calls: fixed-width big-endian groupId, little-endian u64 epoch,
 * fixed-width root and commitment, then the boolean byte. Getting this wrong
 * is silent — a wrong digest is a rejected proof — so it is pinned by a test
 * against the measured artifact.
 */
export function encodeBatchStatement(statement) {
    // The guest's bincode encoding is compact (not ABI-padded): serialize that
    // exact form directly.
    const out = new Uint8Array(BATCH_STATEMENT_BYTES);
    out.set(hexToBytes32(statement.groupId), 0);
    const epoch = statement.epoch;
    for (let i = 0; i < 8; i++)
        out[32 + i] = Number((epoch >> BigInt(8 * i)) & 0xffn);
    out.set(hexToBytes32(statement.membershipRoot), 40);
    out.set(hexToBytes32(statement.batchCommitment), 72);
    out[104] = statement.valid ? 1 : 0;
    return out;
}
function hexToBytes32(hex) {
    const raw = hex.toLowerCase().replace(/^0x/, "");
    if (raw.length !== 64)
        throw new Error(`expected 32 bytes, got ${raw.length / 2}`);
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++)
        bytes[i] = parseInt(raw.slice(2 * i, 2 * i + 2), 16);
    return bytes;
}
/** sha256 over the committed body: the digest a verifier binds as public input. */
export async function batchStatementDigest(statement) {
    const body = encodeBatchStatement(statement);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
    return `0x${[...digest].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}
/**
 * Is this config usable on the given chain?
 *
 * A verifier address is meaningful only on one chain, so a config built for a
 * different chain is inert rather than dangerous. Fails closed.
 */
export function proofConfigApplies(config, chainId) {
    return config !== undefined && config.chainId === chainId && config.programVKey.length === 66;
}
/**
 * Build the `verify(programVKey, wire, outputDigest)` calldata for a proof.
 *
 * Selector is keccak-256 of the signature — the same derivation the measured
 * on-chain run used (keccak, not sha256; the v1 test initially got this wrong
 * and only a keccak selector reaches the contract).
 */
export function verifyCalldata(config, proof) {
    const selector = keccak256(new TextEncoder().encode("verify(bytes32,bytes,bytes32)")).slice(2, 10);
    const word = (hex) => hex.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const wire = proof.wire.toLowerCase().replace(/^0x/, "");
    const length = wire.length / 2;
    const padded = wire.length % 64 === 0 ? wire : wire + "0".repeat(64 - (wire.length % 64));
    // head: programVKey (static), offset to wire (0x60), outputDigest (static)
    return `0x${selector}${word(config.programVKey)}${word("0x60")}${word(proof.outputDigest)}` +
        `${length.toString(16).padStart(64, "0")}${padded}`;
}
/**
 * A {@link ProofGate} that calls an on-chain verifier through JSON-RPC.
 *
 * Uses `eth_call` (the verifier is a view function), so a caller needs only a
 * read provider; no key and no transaction. A deployment without this gate
 * keeps the committed-list behavior untouched.
 */
export function onchainProofGate(config, provider) {
    return {
        config,
        async verify(statement, proof) {
            // A proof of a rejecting statement is refused before any chain call: the
            // statement's own decision is the gate.
            if (!statement.valid)
                return false;
            const expected = await batchStatementDigest(statement);
            if (expected.toLowerCase() !== proof.outputDigest.toLowerCase())
                return false;
            const data = verifyCalldata(config, proof);
            const result = await provider.call?.({ to: config.verifier, data });
            if (typeof result !== "string")
                return false;
            const body = result.toLowerCase().replace(/^0x/, "");
            return body === "0".repeat(63) + "1";
        },
    };
}
export function hubProofGate(opts, provider) {
    return async (statement) => {
        if (!statement.valid)
            return false;
        const digest = await batchStatementDigest(statement);
        // isAttested(bytes32 programId, bytes32 statementDigest)
        const selector = keccak256(new TextEncoder().encode("isAttested(bytes32,bytes32)")).slice(2, 10);
        const word = (hex) => hex.toLowerCase().replace(/^0x/, "").padStart(64, "0");
        const data = `0x${selector}${word(opts.programId)}${word(digest)}`;
        const result = await provider.call?.({ to: opts.hub, data });
        if (typeof result !== "string")
            return false;
        return result.toLowerCase().replace(/^0x/, "") === "0".repeat(63) + "1";
    };
}
