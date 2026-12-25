/**
 * K-3: MLS over the chain's ordered sender-anonymous record.
 *
 * The `MlsRelay` interface is the seam the plan reserved for this (plan §1:
 * "a real deployment puts this on whatever channel the participants share").
 * This relay puts it on the Ethereum transport's own batch record — same
 * calldata, same commitment, same ordering, and therefore the same K-2
 * sender-anonymity statement.
 *
 * ## How MLS rides the batch record
 *
 * MLS ciphertext is *group-addressed*: one `PrivateMessage` decrypts for every
 * member of the epoch. The batch record is *per-member*: every message index
 * must appear once per member (`batchShapeErrors`), because the KEM path seals
 * a distinct ciphertext to each member. Both are satisfied by posting one
 * entry per member with the *same* MLS ciphertext bytes: the shape invariant
 * counts entries, not distinct bytes, so the batch is valid; the K-1 predicate
 * ("every message sealed to every member exactly once") is satisfied; and a
 * reader holding MLS state for its own leaf decrypts its own entry — the
 * duplicates are inert to everyone else.
 *
 * ## Welcomes and key packages
 *
 * MLS needs two out-of-band channels the batch record does not natively
 * carry: a Welcome (delivered to one specific joiner) and a published key
 * package (read by whoever Adds that member). Both ride the same record in
 * prefixed single-message batches — no new batch kind, no new predicate.
 *
 * ## Ordering
 *
 * `GroupRegistry.commitFullBatch` stores batches under a per-group nonce and
 * the relay maps nonce -> log position directly, so MLS's order-sensitivity
 * (commit before everything from its epoch) is enforced by chain ordering.
 *
 * ## What this does NOT do
 *
 * No transport-interface change, no batch-layout change, no contract change,
 * no proof-statement change. K-2 applies to these batches unchanged: the
 * public inputs are group id, epoch, membership root, and batch commitment,
 * and the sender is never named on chain (the `writer` is the gas payer, not
 * the MLS sender — MLS ciphertext authenticates its own sender).
 */
import type { Address, Hex } from "@mythdao/contract-api";
import type { GroupId, Member } from "./index.js";
import type { MlsRelay } from "./mls.js";
import type { OnChainTransport, WireBatch } from "./onchain.js";
/** Options for the chain-backed MLS relay. */
export interface ChainMlsRelayOptions {
    /** The chain transport this relay posts through and reads from. */
    transport: OnChainTransport;
    /**
     * Who pays for postings (the *writer*, not the MLS sender — see above).
     * Must be a member of every group this relay posts to.
     */
    writer: Member;
    /**
     * The relay's own view of how many batches each group has. Optional: when a
     * relay is the only writer, `postedBatches()` counts suffice; when several
     * writers share a group, supply a shared map so positions stay monotonic.
     */
    batchCount?: Map<GroupId, bigint>;
}
/**
 * An MLS relay backed by the on-chain batch record.
 *
 * Holds no per-group MLS state: the MLS client (see `MlsTransport`) owns that.
 * A fresh relay instance reconstructs the session from chain data alone via
 * receipt recovery — the same guarantee the KEM transport gives its readers.
 */
export declare class ChainMlsRelay implements MlsRelay {
    #private;
    /**
     * Declare that this relay serves `group`, so key packages can be published
     * (and resolved) before the relay's first post.
     *
     * Optional, because the common flow learns groups from posting; a joiner's
     * relay calls this once with the group it is joining.
     */
    serve(group: GroupId): void;
    constructor(opts: ChainMlsRelayOptions);
    post(groupId: GroupId, bytes: Hex): Promise<void>;
    sendWelcome(to: Address, groupId: GroupId, welcome: Hex, joinAt: bigint): Promise<void>;
    publishKeyPackage(account: Address, keyPackage: Hex): Promise<void>;
    keyPackageOf(account: Address): Promise<Hex | undefined>;
    readWelcome(to: Address, groupId: GroupId): Promise<{
        welcome: Hex;
        joinAt: bigint;
    } | undefined>;
    /**
     * The group's application log, reconstructed from the chain record.
     *
     * Only application carries appear here; Welcome/key-package batches are
     * control data and are skipped (MLS delivers those out of band, and this
     * relay's dedicated readers are `readWelcome`/`keyPackageOf`).
     */
    read(groupId: GroupId, cursor: {
        position: bigint;
    }): Promise<{
        bytes: Hex;
        position: bigint;
    }[]>;
    /**
     * One recorded batch by nonce, for callers that need the raw record.
     *
     * Exposed because the anonymity test inspects *entries* (whose accounts the
     * record names) rather than reconstructed MLS ciphertext. Resolves in-process
     * batches first, then receipt recovery.
     */
    readRawBatch(groupId: GroupId, nonce: bigint): Promise<WireBatch | undefined>;
}
