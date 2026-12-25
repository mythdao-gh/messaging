/**
 * K-4: package the verifying key and verifier deployment so enabling proof
 * verification is a configuration change.
 *
 * A deployment without proofs keeps today's committed-list behavior: the chain
 * records the batch, and a reader that supplied no proof configuration reads it
 * exactly as before. Turning proofs on is then a config value — the verifier
 * address and the program verifying key — not a code change. That is the whole
 * of K-4: the proof is *optional* at every layer, and the layer that decides
 * whether to require one is configuration.
 *
 * ## What the on-chain statement is
 *
 * The K-1 guest commits five public values (in this order):
 *
 * | field            | encoding                                |
 * |------------------|-----------------------------------------|
 * | groupId          | 32 bytes                                 |
 * | epoch            | u64 little-endian                        |
 * | membershipRoot   | 32 bytes                                 |
 * | batchCommitment  | 32 bytes                                 |
 * | valid            | 1 byte (0 or 1)                          |
 *
 * Bincode's serialization of [`commit`] writes a u64 length prefix over the
 * whole 105-byte body, and Ziren's public-values digest is `sha256(body)` —
 * *not* sha256 over the prefixed buffer. The measured K-1 artifact confirms
 * this: `sha256(body) === statement.output_digest`.
 *
 * ## What the verifier call is
 *
 * The compact-shrink Solidity verifier (the selected hash-based terminal, see
 * docs/ZIREN-K-SERIES.md) exposes:
 *
 * ```
 * verify(bytes32 programVKey, bytes calldata wire, bytes32 outputDigest) returns (bool)
 * ```
 *
 * where `outputDigest` is the public-values digest above and `programVKey` is
 * `statement.json`'s `program_vkey`. A deployment is thus three values:
 * verifier address, programVKey, and any statement-specific bindings.
 */
import type { Address, Hex, ReadProvider } from "@mythdao/contract-api";
/** The 105-byte K-1/K-2 public statement. */
export interface BatchStatement {
    groupId: Hex;
    epoch: bigint;
    membershipRoot: Hex;
    batchCommitment: Hex;
    /** The guest's decision; a rejecting proof commits 0 and must be refused. */
    valid: boolean;
}
/** The exact committed byte length: 32 + 8 + 32 + 32 + 1. */
export declare const BATCH_STATEMENT_BYTES = 105;
/**
 * Serialize a statement into the exact bytes the guest commits.
 *
 * This is the encoding Ziren's serializer produces for the guest's five
 * `commit` calls: fixed-width big-endian groupId, little-endian u64 epoch,
 * fixed-width root and commitment, then the boolean byte. Getting this wrong
 * is silent — a wrong digest is a rejected proof — so it is pinned by a test
 * against the measured artifact.
 */
export declare function encodeBatchStatement(statement: BatchStatement): Uint8Array;
/** sha256 over the committed body: the digest a verifier binds as public input. */
export declare function batchStatementDigest(statement: BatchStatement): Promise<Hex>;
/**
 * A proof of one batch's statement, as the on-chain verifier accepts it.
 *
 * `wire` is the compact-shrink packet (raw or depth-first encoded). It is
 * opaque to this layer: verification — and any decompression the packet format
 * implies — is the verifier contract's job.
 */
export interface BatchProof {
    /** The whole verifier packet (including its mode byte / version header). */
    wire: Hex;
    /** The output digest the proof must match, from the statement. */
    outputDigest: Hex;
}
/**
 * Where the verifier lives and which program key it admits.
 *
 * This is the K-4 configuration: a deployment either supplies one of these or
 * it does not. Nothing else in the transport changes.
 */
export interface ProofConfig {
    /** The deployed verifier (the compact-shrink terminal's entry contract). */
    verifier: Address;
    /**
     * The program verifying key the guest compiled to (`statement.json`'s
     * `program_vkey`). A proof for another program is refused on chain.
     */
    programVKey: Hex;
    /**
     * Chain the verifier is deployed on. A config is only valid on its chain:
     * the same address on another chain is a different contract (or nothing).
     */
    chainId: number;
}
/**
 * Optional proof enforcement for a batch reader.
 *
 * When supplied, a consumer that reads a batch can require an accepted proof
 * before trusting it; when absent, behavior is exactly today's committed-list
 * path. Nothing in `GroupRegistry` changes.
 */
export interface ProofGate {
    config: ProofConfig;
    /**
     * Verify a proof against a statement on chain.
     *
     * Returns true only for an accepted proof of a *valid* statement. A proof of
     * `valid=false` is a well-formed rejection and is refused, as is any digest
     * mismatch — both are the statement's decision, not a transport error.
     */
    verify(statement: BatchStatement, proof: BatchProof): Promise<boolean>;
}
/**
 * Is this config usable on the given chain?
 *
 * A verifier address is meaningful only on one chain, so a config built for a
 * different chain is inert rather than dangerous. Fails closed.
 */
export declare function proofConfigApplies(config: ProofConfig | undefined, chainId: number): config is ProofConfig;
/**
 * Build the `verify(programVKey, wire, outputDigest)` calldata for a proof.
 *
 * Selector is keccak-256 of the signature — the same derivation the measured
 * on-chain run used (keccak, not sha256; the v1 test initially got this wrong
 * and only a keccak selector reaches the contract).
 */
export declare function verifyCalldata(config: ProofConfig, proof: BatchProof): Hex;
/**
 * A {@link ProofGate} that calls an on-chain verifier through JSON-RPC.
 *
 * Uses `eth_call` (the verifier is a view function), so a caller needs only a
 * read provider; no key and no transaction. A deployment without this gate
 * keeps the committed-list behavior untouched.
 */
export declare function onchainProofGate(config: ProofConfig, provider: ReadProvider & {
    call?: (tx: {
        to: Address;
        data: Hex;
    }) => Promise<Hex>;
}): ProofGate;
/**
 * A K-4 proof gate that trusts an {@link AttestationHub} instead of verifying a
 * wire itself.
 *
 * The statement is attested in a generic proof batch by the hub
 * (`@mythdao/attest`): `statementDigest` is the K-4 digest
 * (`sha256(encodeBatchStatement)`), recorded under the aggregator's programId.
 * A deployment with a hub therefore never embeds a proof system in messaging;
 * it asks the hub one question. With no hub, callers keep `onchainProofGate`
 * or the committed-list path.
 */
export interface AttestationHubGateOptions {
    /** AttestationHub address on `chainId`. */
    hub: Address;
    /** The programId the hub records this statement under. */
    programId: Hex;
    chainId: number;
}
export declare function hubProofGate(opts: AttestationHubGateOptions, provider: ReadProvider & {
    call?: (tx: {
        to: Address;
        data: Hex;
    }) => Promise<Hex>;
}): (statement: BatchStatement) => Promise<boolean>;
