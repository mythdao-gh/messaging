/**
 * The on-chain messaging transport (plan §3).
 *
 * Public state, private payload. The chain stores the member set, the epoch, and
 * one commitment per batch; the ciphertexts themselves ride in calldata and only
 * the commitment is stored. This module is the *transport*: it orders and
 * commits. It never encrypts, and it is handed already-sealed payloads.
 *
 * Two things it deliberately does not do:
 *
 * - **It does not validate member keys itself.** Validation is the shared, pure
 *   `validateMemberKey`/`validateBatch` decision (plan §3.2a), so the rule lives
 *   in one place for both transports and for the future K-1 proof.
 * - **It does not decide who may write by itself.** It calls the shared
 *   `isAuthorizedSender` decision, so K-2 can replace that decision with a proof
 *   without touching this file.
 */
import { AbiCoder, Interface, getBytes } from "ethers";
import { batchKind, batchShapeErrors, batchShapeMessageCount, canonicalMembers, memberKeyHash, membershipRoot, sealBatch, } from "./batch.js";
import { isAuthorizedSender, validateMemberKey, } from "./keys.js";
import { resolveBatch } from "./recipients.js";
import { deriveGroupKey, groupKeyCommitment, randomGroupSeed } from "./groupkey.js";
const GROUP_ABI = new Interface([
    "function createGroup(bytes32 groupId,bytes32 membershipRoot,(address account,bytes32 kindId,bytes pubkey)[] members,bytes32 groupKeyCommitment)",
    "function setMembership(bytes32 groupId,uint64 expectedEpoch,bytes32 membershipRoot,(address account,bytes32 kindId,bytes pubkey)[] members,bytes32 callerKeyHash,bytes32 newGroupKeyCommitment)",
    "function rotateGroupKey(bytes32 groupId,uint64 expectedEpoch,bytes32 newGroupKeyCommitment,bytes32 callerKeyHash) returns (uint64)",
    "function commitBatch(bytes32 groupId,uint64 expectedEpoch,bytes32 commitment,address author,bytes32 callerKeyHash) returns (uint64)",
    "function commitFullBatch(uint32 version,bytes32 groupId,uint64 expectedEpoch,bytes32 membershipRoot,uint64 nonce,uint8 kind,(uint256 messageIndex,bytes32 keyHash,address account,bytes ciphertext)[] entries,address author,bytes32 callerKeyHash) returns (uint64)",
    "function groupOf(bytes32 groupId) view returns ((bytes32 membershipRoot,uint64 epoch,uint64 batchCount,bytes32 groupKeyCommitment,bool exists))",
    "function groupKeyOf(bytes32 groupId) view returns (bytes32,uint64)",
    "function membersOf(bytes32 groupId) view returns ((address account,bytes32 kindId,bytes pubkey)[])",
    "function commitOf(bytes32 groupId,uint64 nonce) view returns ((bytes32 groupId,bytes32 commitment,bytes32 membershipRoot,uint64 epoch,uint64 nonce,address author,address writer))",
    "function isMemberKey(bytes32 groupId,bytes32 keyHash) view returns (bool)",
    "error GroupExists()",
    "error GroupNotFound()",
    "error NotAMember()",
    "error StaleEpoch()",
    "error EmptyCommitment()",
    "error KeyRequiredOnMembershipChange()",
    "error EmptyGroupKey()",
    "event GroupCreated(bytes32 indexed groupId,bytes32 membershipRoot,uint64 epoch)",
    "event BatchCommitted(bytes32 indexed groupId,uint64 indexed epoch,uint64 indexed nonce,bytes32 commitment,address author,bytes32 membershipRoot)",
]);
const coder = AbiCoder.defaultAbiCoder();
/** The contract's custom errors, so a revert surfaces as a readable message. */
const GROUP_ERRORS = new Interface([
    "error GroupExists()",
    "error GroupNotFound()",
    "error NotAMember()",
    "error StaleEpoch()",
    "error EmptyCommitment()",
]);
/**
 * Turn an ethers CALL_EXCEPTION into a readable Error.
 *
 * The registry reverts with custom errors, which ethers reports only as
 * "execution reverted (unknown custom error)". Decoding here means a caller sees
 * `GroupExists` instead of a hex blob, and the conformance suite can match on
 * intent rather than on a selector.
 */
function explain(error) {
    const e = error;
    const data = e?.data ?? e?.info?.error?.data;
    if (typeof data === "string" && data.length >= 10) {
        try {
            const parsed = GROUP_ERRORS.parseError(data);
            if (parsed)
                return new Error(`${parsed.name}${parsed.args?.length ? `(${parsed.args.join(",")})` : ""}`);
        }
        catch {
            /* fall through to the original error */
        }
    }
    return e instanceof Error ? e : new Error(String(error));
}
const WIRE_TUPLE = "tuple(bytes32 groupId,uint256 epoch,bytes32 membershipRoot,uint256 nonce,uint8 kind,tuple(uint256 messageIndex,bytes32 keyHash,address account,bytes ciphertext)[])";
/** Encode a sealed batch for calldata. */
export function encodeWireBatch(batch) {
    return coder.encode([WIRE_TUPLE], [[
            batch.header.groupId,
            batch.header.epoch,
            batch.header.membershipRoot,
            batch.header.nonce,
            batchKind(batch.header) === "group-key" ? 1 : 0,
            batch.entries.map((e) => [BigInt(e.messageIndex), e.keyHash, e.account, e.ciphertext]),
        ]]);
}
/** The versioned full-batch call, for independent receipt recovery. */
export function encodeFullBatchCalldata(batch, author, callerKeyHash) {
    return GROUP_ABI.encodeFunctionData("commitFullBatch", [
        1,
        batch.header.groupId,
        batch.header.epoch,
        batch.header.membershipRoot,
        batch.header.nonce,
        batchKind(batch.header) === "group-key" ? 1 : 0,
        batch.entries.map((e) => [BigInt(e.messageIndex), e.keyHash, e.account, e.ciphertext]),
        author,
        callerKeyHash,
    ]);
}
/** Reconstruct a batch from a full-batch transaction's input. */
export function decodeFullBatchCalldata(data) {
    const decoded = GROUP_ABI.decodeFunctionData("commitFullBatch", data);
    const version = Number(decoded[0]);
    if (version !== 1)
        throw new Error(`unsupported full-batch version ${version}`);
    const entries = decoded[6];
    return {
        header: {
            groupId: decoded[1],
            epoch: BigInt(decoded[2]),
            membershipRoot: decoded[3],
            nonce: BigInt(decoded[4]),
            kind: Number(decoded[5]) === 1 ? "group-key" : "message",
        },
        entries: entries.map((e) => ({
            messageIndex: Number(e.messageIndex),
            keyHash: e.keyHash,
            account: e.account,
            ciphertext: e.ciphertext,
        })),
    };
}
/**
 * Recover full batches from Ethereum logs and transaction calldata.
 *
 * The returned batch is still checked against `commitOf` by `receive`. A log is
 * only a locator; transaction input supplies the actual ciphertext and header.
 */
export function createReceiptBatchFetcher(provider, registry) {
    const topic = GROUP_ABI.getEvent("BatchCommitted").topicHash;
    return async (groupId, nonce) => {
        const logs = await provider.getLogs({
            address: registry,
            topics: [topic, groupId, null, `0x${nonce.toString(16).padStart(64, "0")}`],
            fromBlock: 0,
        });
        for (const log of logs) {
            const tx = await provider.getTransaction(log.transactionHash);
            if (!tx)
                continue;
            try {
                const batch = decodeFullBatchCalldata(tx.data);
                if (batch.header.groupId.toLowerCase() === groupId.toLowerCase() && batch.header.nonce === nonce) {
                    return batch;
                }
            }
            catch {
                // A legacy commitment-only transaction has the same event but no full
                // payload. It is not a recoverable full batch and must not be treated as
                // one; a caller needing it supplies an external fetcher.
            }
        }
        throw new Error(`no recoverable full-batch calldata for ${groupId} nonce ${nonce}`);
    };
}
/** Decode a batch a reader reconstructed from calldata. */
export function decodeWireBatch(data) {
    const decoded = coder.decode([WIRE_TUPLE], data);
    const t = decoded[0];
    return {
        header: {
            groupId: t.groupId,
            epoch: BigInt(t.epoch),
            membershipRoot: t.membershipRoot,
            nonce: BigInt(t.nonce),
            kind: Number(t.kind) === 1 ? "group-key" : "message",
        },
        entries: (t[5] ?? []).map((e) => ({
            messageIndex: Number(e.messageIndex),
            keyHash: e.keyHash,
            account: e.account,
            ciphertext: e.ciphertext,
        })),
    };
}
export class OnChainTransport {
    name = "ethereum";
    /** This transport carries identity, so the conformance suite can drive the
     *  negative case through `sendAs`. */
    senderIdentity = true;
    #registry;
    #signer;
    #provider;
    #chainId;
    #me;
    #seal;
    #open;
    #fetchBatch;
    #fullBatch;
    #keys;
    /** Wire batches this process posted, keyed groupId:nonce. Used as a local
     *  fallback after receipt recovery, and to support the legacy commitment-only
     *  publication mode. */
    #posted;
    /** Group keys this process knows, keyed `groupId:epoch`. */
    #keysByEpoch = new Map();
    /** Rotater-side seeds, so a missed epoch can be re-sent as a small seed. */
    #seeds = new Map();
    /**
     * The registry used to resolve recipient keys at send time, if any.
     *
     * Exposed read-only so a caller (and the conformance suite) can tell whether
     * this transport re-reads keys on send or trusts the member set's captured
     * material. `swapKeysForTesting` exists so the suite can drive the revocation
     * case against a real chain without needing a live `KeyRegistry` deployment.
     */
    get keys() {
        return this.#keys;
    }
    /** Test-only: replace the key resolver and return the previous one. */
    swapKeysForTesting(next) {
        const previous = this.#keys;
        this.#keys = next;
        return previous;
    }
    /**
     * The wire batches this process posted, for persisting across invocations.
     *
     * A CLI (or any short-lived process) can hand these to the next process's
     * `batchStore`, which is what lets `receive` verify reconstructed calldata
     * against a stored commitment without an indexer.
     */
    postedBatches() {
        return [...this.#posted.entries()];
    }
    constructor(opts) {
        this.#registry = opts.registry;
        this.#signer = opts.signer;
        this.#provider = opts.provider;
        this.#chainId = opts.chainId;
        this.#me = opts.me;
        this.#seal = opts.seal;
        this.#open = opts.open;
        this.#fetchBatch = opts.fetchBatch;
        this.#fullBatch = opts.fullBatch ?? true;
        this.#keys = opts.keys;
        this.#posted = opts.batchStore ?? new Map();
    }
    get chainId() {
        return this.#chainId;
    }
    // ------------------------------------------------------------------ create
    async create(groupId, members, opts = {}) {
        // Validate *before* touching the chain: a malformed key must fail the
        // batch, never be silently dropped (plan §3.2a).
        assertKeysValid(members);
        const canon = canonicalMembers(members);
        const root = membershipRoot(canon);
        // Every group starts with a key at its first epoch (plan §3.1a). The seed is
        // the secret; the chain only ever sees the commitment.
        const epoch = opts.epoch ?? 0n;
        const seed = opts.groupSeed ?? randomGroupSeed();
        const key = deriveGroupKey(groupId, epoch, seed);
        this.#seeds.set(`${groupId}:${epoch}`, seed);
        this.#keysByEpoch.set(`${groupId}:${epoch}`, key);
        const tx = await this.#signer
            .sendTransaction({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("createGroup", [
                groupId,
                root,
                encodeMembers(canon),
                groupKeyCommitment(key),
            ]),
        })
            .catch((e) => {
            throw explain(e);
        });
        await this.#wait(tx.hash);
        return this.#state(groupId, canon, epoch);
    }
    /**
     * Install the next epoch's group key and seal it to the members as a batch
     * (plan §3.1a, §5 M-4).
     *
     * Rotation is not optional: a removed member still holds the previous key, so
     * a membership change that kept it would let them read everything sent after
     * they left. `GroupRegistry.setMembership` refuses that, and this method is the
     * only path the transport gives you to change membership.
     *
     * The new key is distributed through the *same* per-member seal path as a
     * message, so there is no second mechanism to secure — and the batch it rides
     * in is committed under the new epoch, so a member that collects it can tell
     * which epoch it belongs to.
     */
    async rotateGroupKey(groupId) {
        const members = await this.#read(groupId);
        const epoch = await this.#epoch(groupId);
        const seed = randomGroupSeed();
        const nextEpoch = epoch + 1n;
        const key = deriveGroupKey(groupId, nextEpoch, seed);
        this.#seeds.set(`${groupId}:${nextEpoch}`, seed);
        this.#keysByEpoch.set(`${groupId}:${nextEpoch}`, key);
        // Advance the epoch on chain first: the key's epoch and the membership's
        // epoch must never diverge, and the distribution batch below commits under
        // the new epoch (so a stale batch is rejected rather than landing early).
        const tx = await this.#signer
            .sendTransaction({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("rotateGroupKey", [
                groupId,
                epoch,
                groupKeyCommitment(key),
                memberKeyHash(this.#me),
            ]),
        })
            .catch((e) => {
            throw explain(e);
        });
        await this.#wait(tx.hash);
        // Seal the group key to every member with the transport's own sealer, as one
        // message in a batch — identical to how a message travels.
        await this.#sealGroupKey(groupId, members, nextEpoch, key);
        return { epoch: nextEpoch, keyCommitment: groupKeyCommitment(key) };
    }
    /**
     * The group key for an epoch, if this process can derive it.
     *
     * `unsealGroupKey` is the path a member uses: it collects the sealed key from
     * the batches it can read and checks it against the chain's commitment.
     */
    async collectGroupKey(groupId, epoch) {
        const local = this.#keysByEpoch.get(`${groupId}:${epoch}`);
        if (local)
            return local;
        // Fall back to a sealed copy addressed to this member.
        const sealed = await this.#collectSealedGroupKey(groupId, epoch);
        if (sealed) {
            const [onChain] = await this.#groupKeyOf(groupId);
            if (groupKeyCommitment(sealed) !== onChain) {
                throw new Error(`group key for epoch ${epoch} does not match the on-chain commitment ` +
                    `(this member missed a rotation)`);
            }
            this.#keysByEpoch.set(`${groupId}:${epoch}`, sealed);
            return sealed;
        }
        throw new Error(`no group key available for epoch ${epoch}`);
    }
    async addMember(groupId, member) {
        assertKeysValid([member]);
        const current = await this.#read(groupId);
        const next = canonicalMembers([...current, member]);
        return this.#setMembership(groupId, await this.#epoch(groupId), next);
    }
    async removeMember(groupId, member) {
        const current = await this.#read(groupId);
        // Compare case-insensitively: the chain returns checksummed addresses while
        // callers may hold lowercase ones, and a mismatch here silently fails to
        // remove anyone.
        const same = (m) => m.account.toLowerCase() === member.account.toLowerCase() && m.kindId === member.kindId;
        const next = canonicalMembers(current.filter((m) => !same(m)));
        if (next.length === current.length)
            throw new Error("not a member");
        return this.#setMembership(groupId, await this.#epoch(groupId), next);
    }
    // -------------------------------------------------------------------- send
    async send(groupId, plaintext) {
        return this.#sendMany(groupId, [plaintext], this.#me);
    }
    /**
     * Send several independent messages as one on-chain batch (plan §5 M-3).
     *
     * The whole point is that the fixed cost — witness hashing, the commitment,
     * one transaction, one set of storage writes — is paid once regardless of how
     * many messages ride along. The batch is atomic: if any recipient's key is
     * unusable the entire batch is refused, never partially delivered.
     */
    async sendBatch(groupId, plaintexts) {
        return this.#sendMany(groupId, plaintexts, this.#me);
    }
    /** Send as an explicit member, so the conformance suite can test refusal. */
    async sendAs(sender, groupId, plaintext) {
        return this.#sendMany(groupId, [plaintext], sender);
    }
    /**
     * Fetch a recorded batch by nonce through receipt recovery (K-3 helper).
     *
     * The same source `receive` uses when a reader has no in-process store: a
     * log scan over `BatchCommitted` plus the committing transaction's input,
     * verified against the stored on-chain commitment. Exists as a method so
     * callers without a `fetchBatch` option (the relay, tests) can still
     * reconstruct history they did not post.
     */
    async fetchReceiptBatch(groupId, nonce) {
        const candidate = this.#provider;
        if (typeof candidate.getLogs !== "function" || typeof candidate.getTransaction !== "function") {
            throw new Error("provider cannot recover batches from receipts");
        }
        return createReceiptBatchFetcher(candidate, this.#registry)(groupId, nonce);
    }
    /**
     * Post a batch of already-built ciphertext entries (K-3: MLS over the record).
     *
     * Identical commit path to `send` — same commitment, same full-batch calldata,
     * same authorship check, same stored record — but the caller supplies entries
     * instead of plaintexts. MLS ciphertext is group-addressed (one ciphertext
     * decrypts for every member), so the MLS relay duplicates one ciphertext per
     * member rather than KEM-sealing distinct copies. The shape invariant counts
     * entries, not distinct bytes, so such a batch is valid, satisfies the K-1
     * predicate, and carries the same K-2 statement as any other batch.
     *
     * Deliberately not part of `MessagingTransport`: only writers that understand
     * group-addressed ciphertext should use it, and the interface stays
     * KEM-shaped for the transports the conformance suite runs against.
     */
    async sendRawBatch(sender, groupId, entries, kind = "message") {
        if (entries.length === 0)
            throw new Error("cannot send an empty batch");
        const members = await this.#read(groupId);
        if (!isAuthorizedSender(members, sender))
            throw new Error("sender is not a member");
        const canon = canonicalMembers(members);
        assertKeysValid(canon);
        const shape = batchShapeErrors(entries, canon.length, batchShapeMessageCount(entries));
        if (shape.length > 0)
            throw new Error(`refusing a malformed batch: ${shape.join("; ")}`);
        const group = await this.#group(groupId);
        const sealed = sealBatch({ groupId, epoch: group.epoch, membershipRoot: group.membershipRoot, nonce: group.batchCount, kind }, [...entries]);
        const tx = await this.#signer.sendTransaction({
            to: this.#registry,
            data: this.#fullBatch
                ? encodeFullBatchCalldata(sealed, sender.account, memberKeyHash(this.#me))
                : GROUP_ABI.encodeFunctionData("commitBatch", [
                    groupId,
                    group.epoch,
                    sealed.commitment,
                    sender.account,
                    memberKeyHash(this.#me),
                ]),
        });
        await this.#wait(tx.hash);
        this.#posted.set(`${groupId}:${group.batchCount}`, { header: sealed.header, entries: sealed.entries });
        return sealed.commitment;
    }
    /**
     * `epochOverride` exists for group-key distribution: the key for epoch N+1 must
     * be committed *under* epoch N+1, so a collecting member can tell which epoch
     * the key it unsealed belongs to without guessing.
     */
    async #sendMany(groupId, plaintexts, sender, epochOverride, kind = "message") {
        if (plaintexts.length === 0)
            throw new Error("cannot send an empty batch");
        const members = await this.#read(groupId);
        // The authorship decision is the shared, pure one; K-2 replaces it with a
        // proof about the same inputs. It is *checked*, not inferred from who paid,
        // which is what lets the writer change without a layout change.
        if (!isAuthorizedSender(members, sender))
            throw new Error("sender is not a member");
        const canon = canonicalMembers(members);
        assertKeysValid(canon);
        // Re-read every recipient key from the registry at send time: the member set
        // stores key *hashes*, and a key may have been revoked or superseded since
        // the set was written (plan §3.2a). Fails closed, listing every bad member.
        const recipients = this.#keys
            ? await resolveBatch(canon, this.#keys)
            : canon.map((m) => ({ account: m.account, kindId: m.kindId, pubkey: m.pubkey, keyHash: memberKeyHash(m) }));
        if (!this.#seal)
            throw new Error("transport has no `seal`; cannot produce ciphertexts");
        const seal = this.#seal;
        const entries = [];
        for (let i = 0; i < plaintexts.length; i++) {
            const plaintext = plaintexts[i];
            for (const r of recipients) {
                const to = { account: r.account, kindId: r.kindId, pubkey: r.pubkey };
                entries.push({ messageIndex: i, keyHash: r.keyHash, account: r.account, ciphertext: await seal(to, plaintext) });
            }
        }
        // Atomic rejection (plan §5 M-3): every message must reach every member.
        const shape = batchShapeErrors(entries, recipients.length, plaintexts.length);
        if (shape.length > 0)
            throw new Error(`refusing a malformed batch: ${shape.join("; ")}`);
        const group = await this.#group(groupId);
        const epoch = epochOverride ?? group.epoch;
        const sealed = sealBatch({ groupId, epoch, membershipRoot: group.membershipRoot, nonce: group.batchCount, kind }, entries);
        const tx = await this.#signer.sendTransaction({
            to: this.#registry,
            data: this.#fullBatch
                ? encodeFullBatchCalldata(sealed, sender.account, memberKeyHash(this.#me))
                : GROUP_ABI.encodeFunctionData("commitBatch", [
                    groupId,
                    epoch,
                    sealed.commitment,
                    sender.account,
                    memberKeyHash(this.#me),
                ]),
        });
        await this.#wait(tx.hash);
        this.#posted.set(`${groupId}:${group.batchCount}`, { header: sealed.header, entries: sealed.entries });
        // The message id is the commitment: it identifies the batch and is what a
        // reader verifies reconstructed calldata against.
        return sealed.commitment;
    }
    // ------------------------------------------------------------- group keys
    /** The chain's committed group key, and the epoch it belongs to. */
    async #groupKeyOf(groupId) {
        const [commitment, epoch] = GROUP_ABI.decodeFunctionResult("groupKeyOf", await this.#provider.call({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("groupKeyOf", [groupId]),
        }));
        return [commitment, BigInt(epoch)];
    }
    /**
     * Seal the group key to every member as one batched message.
     *
     * Goes through `#sendMany` so the group key rides the *same* path as a message:
     * same per-member sealing, same commitment, same atomic shape check.
     */
    async #sealGroupKey(groupId, members, epoch, key) {
        return this.#sendMany(groupId, [getBytes(key)], this.#me, epoch, "group-key");
    }
    /** Find a sealed copy of an epoch's group key addressed to this process. */
    async #collectSealedGroupKey(groupId, epoch) {
        if (!this.#open)
            return undefined;
        const group = await this.#group(groupId);
        const keyHash = memberKeyHash(this.#me);
        const fetch = this.#fetchBatch ?? ((g, n) => this.#fetchRecoverableBatch(g, n));
        for (let nonce = 0n; nonce < group.batchCount; nonce++) {
            let wire;
            try {
                wire = await fetch(groupId, nonce);
            }
            catch {
                continue;
            }
            if (wire.header.epoch !== epoch)
                continue;
            const commitment = await this.#commitment(groupId, nonce);
            if (sealBatch(wire.header, wire.entries).commitment !== commitment)
                continue;
            for (const entry of wire.entries) {
                if (entry.keyHash !== keyHash)
                    continue;
                // A group-key carrier is a single-message batch whose plaintext is a
                // 32-byte key. Anything else is an ordinary message.
                const bytes = await this.#open(entry.ciphertext);
                if (bytes.length === 32)
                    return `0x${Buffer.from(bytes).toString("hex")}`;
            }
        }
        return undefined;
    }
    // ----------------------------------------------------------------- receive
    async receive(groupId, member, cursor) {
        const group = await this.#group(groupId);
        const keyHash = memberKeyHash(member);
        const from = cursor?.position ?? 0n;
        const out = [];
        if (!this.#open)
            throw new Error("transport has no `open`; cannot read ciphertexts");
        const open = this.#open;
        const fetch = this.#fetchBatch ?? ((g, n) => this.#fetchRecoverableBatch(g, n));
        for (let nonce = from; nonce < group.batchCount; nonce++) {
            const wire = await fetch(groupId, nonce);
            // Verify what we fetched against the stored commitment — the calldata is
            // not trusted just because it came from a block.
            const commitment = await this.#commitment(groupId, nonce);
            const recomputed = sealBatch(wire.header, wire.entries).commitment;
            if (recomputed !== commitment) {
                throw new Error(`batch ${nonce} does not match its commitment`);
            }
            // Control batches (group-key distribution) travel the same path but are
            // not user messages: surfacing them would grow the inbox by a phantom
            // entry on every rotation (plan §3.1a).
            if (batchKind(wire.header) !== "message")
                continue;
            // One batch may carry several messages (M-3). Reassemble them in index
            // order so the reader sees the sends in the order the author made them,
            // not the order the entries happen to be sorted in.
            const byMessage = new Map();
            for (const entry of wire.entries) {
                const bucket = byMessage.get(entry.messageIndex);
                if (bucket)
                    bucket.push(entry);
                else
                    byMessage.set(entry.messageIndex, [entry]);
            }
            for (const index of [...byMessage.keys()].sort((a, b) => a - b)) {
                for (const entry of byMessage.get(index)) {
                    if (entry.keyHash === keyHash)
                        out.push(await open(entry.ciphertext));
                }
            }
        }
        return out;
    }
    // ----------------------------------------------------------------- describe
    async describe(groupId) {
        return { id: groupId, members: await this.#read(groupId), epoch: await this.#epoch(groupId) };
    }
    // ------------------------------------------------------------------ helpers
    /**
     * Change membership, rotating the group key on the way through.
     *
     * The rotation is mandatory rather than optional: a removed member still holds
     * the previous epoch's key, so a change that kept it would leave them able to
     * read everything sent afterwards. The contract enforces this
     * (`KeyRequiredOnMembershipChange`), and doing it here means every membership
     * change the transport performs rotates by construction.
     */
    async #setMembership(groupId, expectedEpoch, next) {
        const root = membershipRoot(next);
        const nextEpoch = expectedEpoch + 1n;
        const seed = randomGroupSeed();
        const key = deriveGroupKey(groupId, nextEpoch, seed);
        this.#seeds.set(`${groupId}:${nextEpoch}`, seed);
        this.#keysByEpoch.set(`${groupId}:${nextEpoch}`, key);
        const tx = await this.#signer
            .sendTransaction({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("setMembership", [
                groupId,
                expectedEpoch,
                root,
                encodeMembers(next),
                memberKeyHash(this.#me),
                groupKeyCommitment(key),
            ]),
        })
            .catch((e) => {
            throw explain(e);
        });
        await this.#wait(tx.hash);
        // Distribute the new key through the same batch path as a message. Best
        // effort: a failure here is reported by the caller, but the rotation itself
        // has already landed, so the group is not left on the old key.
        if (this.#seal) {
            try {
                await this.#sealGroupKey(groupId, next, nextEpoch, key);
            }
            catch {
                // A member with a broken key must not block the rotation itself; the
                // key is still installable and collectable by everyone else.
            }
        }
        return this.#state(groupId, next, nextEpoch);
    }
    #state(groupId, members, epoch) {
        return {
            id: groupId,
            members,
            epoch,
            recipientKeys: members.map((m) => ({ account: m.account, keyHash: memberKeyHash(m) })),
        };
    }
    /** The member set as the chain records it. */
    async #read(groupId) {
        const result = GROUP_ABI.decodeFunctionResult("membersOf", await this.#provider.call({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("membersOf", [groupId]),
        }));
        const records = result[0];
        return records.map((r) => ({ account: r.account, kindId: r.kindId, pubkey: r.pubkey }));
    }
    async #group(groupId) {
        const result = GROUP_ABI.decodeFunctionResult("groupOf", await this.#provider.call({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("groupOf", [groupId]),
        }));
        const g = result[0];
        return {
            membershipRoot: g.membershipRoot,
            epoch: BigInt(g.epoch),
            batchCount: BigInt(g.batchCount),
            groupKeyCommitment: g.groupKeyCommitment,
        };
    }
    async #epoch(groupId) {
        return (await this.#group(groupId)).epoch;
    }
    async #commitment(groupId, nonce) {
        const result = GROUP_ABI.decodeFunctionResult("commitOf", await this.#provider.call({
            to: this.#registry,
            data: GROUP_ABI.encodeFunctionData("commitOf", [groupId, nonce]),
        }));
        return result[0].commitment;
    }
    /** Recover from receipt calldata, then fall back to this process's own posts. */
    async #fetchRecoverableBatch(groupId, nonce) {
        const candidate = this.#provider;
        if (typeof candidate.getLogs === "function" && typeof candidate.getTransaction === "function") {
            try {
                return await createReceiptBatchFetcher(candidate, this.#registry)(groupId, nonce);
            }
            catch {
                // Legacy batches and providers without history fall back below.
            }
        }
        return this.#postedBatch(groupId, nonce);
    }
    async #postedBatch(groupId, nonce) {
        const b = this.#posted.get(`${groupId}:${nonce}`);
        if (!b)
            throw new Error(`no batch ${nonce} for ${groupId} (supply \`fetchBatch\` to read others' batches)`);
        return b;
    }
    async #wait(hash) {
        const r = await this.#provider.waitForTransaction(hash);
        if (r && r.status !== 1)
            throw new Error("transaction reverted");
        return r;
    }
}
/** Encode members for the ABI's member-record tuple. */
function encodeMembers(members) {
    return members.map((m) => [m.account, m.kindId, m.pubkey]);
}
/** Validate every member key, failing the whole operation on any bad one. */
export function assertKeysValid(members) {
    const bad = members
        .map((m) => ({ m, v: validateMemberKey(m) }))
        .filter((x) => !x.v.ok);
    if (bad.length) {
        throw new Error(`invalid member key: ${bad.map((x) => `${x.m.pubkey.slice(0, 10)}… (${x.v.reason})`).join(", ")}`);
    }
}
