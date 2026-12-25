import { memberKeyHash } from "./batch.js";
/**
 * An MLS relay backed by the on-chain batch record.
 *
 * Holds no per-group MLS state: the MLS client (see `MlsTransport`) owns that.
 * A fresh relay instance reconstructs the session from chain data alone via
 * receipt recovery — the same guarantee the KEM transport gives its readers.
 */
export class ChainMlsRelay {
    #transport;
    #writer;
    #counts;
    /** Groups each account is known under, for key-package publication. */
    #packageTarget = new Map();
    /**
     * Declare that this relay serves `group`, so key packages can be published
     * (and resolved) before the relay's first post.
     *
     * Optional, because the common flow learns groups from posting; a joiner's
     * relay calls this once with the group it is joining.
     */
    serve(group) {
        this.#packageTarget.set(this.#writer.account.toLowerCase(), group);
    }
    constructor(opts) {
        this.#transport = opts.transport;
        this.#writer = opts.writer;
        this.#counts = opts.batchCount;
    }
    // ------------------------------------------------------------------ posting
    async post(groupId, bytes) {
        // One MLS ciphertext duplicated per member: group-addressed ciphertext in a
        // per-member-shaped batch (see the class comment for why that is valid).
        const entries = await this.#entriesFor(groupId, prefixed(APPLICATION_PREFIX, bytes));
        await this.#transport.sendRawBatch(this.#writer, groupId, entries, "message");
        this.#packageTarget.set(this.#writer.account.toLowerCase(), groupId);
        this.#advance(groupId);
    }
    async sendWelcome(to, groupId, welcome, joinAt) {
        // The Welcome is delivered to one member. It still rides a full-shape batch
        // (every member gets an entry; only the joiner's carries the payload) so
        // no special shape or kind is needed. `joinAt` is the batch count *before*
        // this carry: a joiner starts reading at the next application batch.
        const entries = await this.#entriesFor(groupId, prefixed(WELCOME_PREFIX, welcome), to);
        await this.#transport.sendRawBatch(this.#writer, groupId, entries, "message");
        this.#advance(groupId);
        void joinAt; // joiners re-derive their join point from the record; see readWelcome
    }
    async publishKeyPackage(account, keyPackage) {
        // Key packages are public in MLS (they are what others Add with). They ride
        // each group's own record as a prefixed batch: the group is where Adds
        // happen, so the audience for a package is exactly that group's readers. A
        // package published before any group exists has nowhere to go — the caller
        // publishes after joining/creating at least one group (the relay takes the
        // first group it has seen).
        const group = this.#packageTarget.get(account.toLowerCase());
        if (!group) {
            throw new Error(`no group to publish ${account}'s key package under ` +
                "(the relay learns its group on first post; publish after create/join)");
        }
        // Addressed to the owning member only: a package carry must not land on
        // other members' entries, or a scan for their package would find this one
        // (the "hpke keys not unique" failure mode).
        const entries = await this.#entriesFor(group, prefixed(KEY_PACKAGE_PREFIX, keyPackage), account);
        await this.#transport.sendRawBatch(this.#writer, group, entries, "message");
        this.#advance(group);
    }
    async keyPackageOf(account) {
        // Packages accumulate; the newest one wins (a member may refresh).
        for (const group of this.#packageTarget.values()) {
            for (let nonce = 0n;; nonce += 1n) {
                const batch = await this.#batchAt(group, nonce);
                if (!batch)
                    break;
                for (const e of batch.entries) {
                    if (e.account.toLowerCase() !== account.toLowerCase())
                        continue;
                    const unprefixed = unprefix(KEY_PACKAGE_PREFIX, e.ciphertext);
                    if (unprefixed)
                        return unprefixed;
                }
            }
        }
        return undefined;
    }
    async readWelcome(to, groupId) {
        // Scan the group's batches for a Welcome carry addressed to `to`. Returns
        // the position *after* the Welcome batch, which is the join point: the
        // commits before it built the epoch the joiner entered with.
        let welcome;
        let joinAt = 0n;
        for (let nonce = 0n;; nonce += 1n) {
            const batch = await this.#batchAt(groupId, nonce);
            if (!batch)
                break;
            const mine = batch.entries.find((e) => e.account.toLowerCase() === to.toLowerCase() && unprefix(WELCOME_PREFIX, e.ciphertext));
            if (mine) {
                welcome = unprefix(WELCOME_PREFIX, mine.ciphertext);
                joinAt = nonce + 1n;
            }
        }
        return welcome ? { welcome, joinAt } : undefined;
    }
    // ------------------------------------------------------------------ reading
    /**
     * The group's application log, reconstructed from the chain record.
     *
     * Only application carries appear here; Welcome/key-package batches are
     * control data and are skipped (MLS delivers those out of band, and this
     * relay's dedicated readers are `readWelcome`/`keyPackageOf`).
     */
    async read(groupId, cursor) {
        const out = [];
        for (let nonce = 0n;; nonce += 1n) {
            const batch = await this.#batchAt(groupId, nonce);
            if (!batch)
                break;
            // Application carries are the batches whose first entry holds an
            // application-prefixed ciphertext. A batch is one MLS message here.
            const raw = unprefix(APPLICATION_PREFIX, batch.entries[0].ciphertext);
            if (raw)
                out.push({ bytes: raw, position: nonce });
        }
        return out.filter((e) => e.position >= cursor.position);
    }
    // ----------------------------------------------------------------- private
    /** Build a full-shape entry set for one group-addressed ciphertext. */
    async #entriesFor(groupId, payload, only) {
        const state = await this.#transport.describe(groupId);
        return state.members.map((m) => ({
            messageIndex: 0,
            keyHash: memberKeyHash(m),
            account: m.account,
            ciphertext: only && m.account.toLowerCase() !== only.toLowerCase()
                ? EMPTY_CARRY
                : payload,
        }));
    }
    /** One batch by nonce: receipt recovery, then the in-process store. */
    async #batchAt(groupId, nonce) {
        const posted = this.#transport.postedBatches().find(([key]) => key === `${groupId}:${nonce}`);
        if (posted)
            return posted[1];
        // A relay wired to a transport with `fetchBatch` (log scan, indexer, RPC
        // tx lookup) can read batches it did not post; without one, history it
        // did not see is simply absent, like any other read-only transport.
        try {
            return await this.#transport.fetchReceiptBatch(groupId, nonce);
        }
        catch {
            return undefined;
        }
    }
    /**
     * One recorded batch by nonce, for callers that need the raw record.
     *
     * Exposed because the anonymity test inspects *entries* (whose accounts the
     * record names) rather than reconstructed MLS ciphertext. Resolves in-process
     * batches first, then receipt recovery.
     */
    async readRawBatch(groupId, nonce) {
        return this.#batchAt(groupId, nonce);
    }
    #count(groupId) {
        if (this.#counts)
            return this.#counts.get(groupId) ?? 0n;
        // postedBatches() only sees this process's writes; that is the common
        // single-writer case. Cross-process readers scan until a miss instead.
        let max = -1n;
        for (const [key] of this.#transport.postedBatches()) {
            const [id, n] = splitKey(key);
            if (id.toLowerCase() === groupId.toLowerCase() && n > max)
                max = n;
        }
        return max + 1n;
    }
    #advance(groupId) {
        if (this.#counts) {
            this.#counts.set(groupId, (this.#counts.get(groupId) ?? 0n) + 1n);
        }
    }
}
/** Envelope prefixes, so a reader can tell the three entry kinds apart. */
const APPLICATION_PREFIX = "0x4d4c533a4100"; // "MLS:A\0"
const WELCOME_PREFIX = "0x4d4c533a5700"; // "MLS:W\0"
const KEY_PACKAGE_PREFIX = "0x4d4c533a4b00"; // "MLS:K\0"
/** A filler entry for members a targeted carry is not addressed to. */
const EMPTY_CARRY = "0x00";
function prefixed(prefix, bytes) {
    return `${prefix}${bytes.slice(2)}`;
}
function unprefix(prefix, bytes) {
    if (!bytes.toLowerCase().startsWith(prefix.toLowerCase()))
        return undefined;
    return `0x${bytes.slice(prefix.length)}`;
}
function splitKey(key) {
    const at = key.lastIndexOf(":");
    return [key.slice(0, at), BigInt(key.slice(at + 1))];
}
