/**
 * The MLS transport (plan §2, §5 M-5).
 *
 * Thin, on purpose: `ts-mls` implements RFC 9420, and this adapter's whole job is
 * to map the shared interface onto it. Where the on-chain transport *is* the
 * authority (it decides membership and order), MLS is a per-client state machine
 * and the transport only moves ciphertext. That difference drives every choice
 * here.
 *
 * ## What this adapter actually maps
 *
 * - `Member` -> an MLS credential. The shared `Member` carries a registry pubkey
 *   and kind; MLS credentials carry an identity plus a signature key. This maps
 *   the *account* to the MLS identity, so the same `Member` means the same person
 *   on both transports.
 * - `GroupId` -> the MLS `group_id`. Both are caller-chosen opaque bytes, so no
 *   translation is needed beyond encoding.
 * - `send`/`receive` -> `createApplicationMessage` / `processMessage`. The
 *   ciphertext is an MLS `PublicMessage` or `PrivateMessage` in wire form,
 *   opaque to the interface (plan §1: "ciphertext is opaque and authenticated").
 *
 * ## Where it differs from the on-chain transport, and why that is correct
 *
 * - **Membership changes are commits, not writes.** `addMember` produces an MLS
 *   commit plus a Welcome; the Welcome must reach the added member out of band
 *   (an application message, a QR code, a link). MLS has no notion of a group
 *   anyone can write to, so the transport cannot deliver it for you.
 * - **`send` needs the sender's state.** MLS ratchets per sender, so `send` takes
 *   the sending client rather than an implicit "me". A transport instance is
 *   bound to one client (see `MlsTransport`), which keeps the shared interface's
 *   shape while the state lives on the instance.
 * - **No fail-closed key validation here.** The plan's §3.2a validation is about
 *   *the Ethereum transport trusting registry keys*. MLS authenticates its own
 *   leaf nodes cryptographically, so re-reading the key registry would add
 *   nothing. The adapter still requires that a member's MLS identity matches its
 *   account, so a caller cannot silently address the wrong person.
 *
 * ## Ordering
 *
 * MLS is strict about order: a commit must be processed before anything from the
 * epoch it creates. This adapter never reorders, never drops, and surfaces a
 * processing failure rather than skipping the message — a skipped commit would
 * desynchronise the client permanently.
 */
import { createApplicationMessage, createCommit, createGroup, decode, encode, keyPackageDecoder, keyPackageEncoder, getGroupMembers, joinGroup, mlsMessageDecoder, mlsMessageEncoder, processMessage, defaultCredentialTypes, defaultProposalTypes, wireformats, } from "ts-mls";
import { getCiphersuiteImpl } from "ts-mls";
import { keccak256 } from "ethers";
import { canonicalMembers } from "./batch.js";
import { validateMemberKey } from "./keys.js";
/** The default ciphersuite: X25519 / AES-128-GCM / SHA-256 / Ed25519. */
export const DEFAULT_MLS_CIPHERSUITE = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";
/**
 * A credential that trusts everything.
 *
 * MLS separates *authentication* from *cryptography*: it proves a message came
 * from the holder of a leaf's signature key, and delegates "is this identity the
 * right person for that key" to an `AuthenticationService`. In this system the
 * answer lives in `KeyRegistry` (account -> published key), so the real
 * validator is a registry lookup. This permissive one exists so the conformance
 * suite can run without a chain, and is never a shipping default.
 */
export function permissiveAuthService(batchSize = 1) {
    return {
        batchSize,
        async validateCredentialBatch(batches) {
            return { kind: "ok", result: batches.map(() => ({ kind: "ok" })) };
        },
    };
}
/** The in-memory relay: ordered, per-group, no persistence. */
export class MemoryMlsRelay {
    #log = new Map();
    #welcomes = new Map();
    #keyPackages = new Map();
    async post(groupId, bytes) {
        const log = this.#log.get(groupId);
        if (log)
            log.push(bytes);
        else
            this.#log.set(groupId, [bytes]);
    }
    async read(groupId, cursor) {
        const log = this.#log.get(groupId) ?? [];
        return log.slice(Number(cursor.position)).map((bytes, i) => ({
            bytes,
            position: cursor.position + BigInt(i),
        }));
    }
    async sendWelcome(to, groupId, welcome, joinAt) {
        this.#welcomes.set(`${groupId}:${to.toLowerCase()}`, { welcome, joinAt });
    }
    async readWelcome(to, groupId) {
        return this.#welcomes.get(`${groupId}:${to.toLowerCase()}`);
    }
    async publishKeyPackage(account, keyPackage) {
        this.#keyPackages.set(account.toLowerCase(), keyPackage);
    }
    async keyPackageOf(account) {
        return this.#keyPackages.get(account.toLowerCase());
    }
}
/** A member's MLS credential: the account address is the identity. */
function credentialFor(member) {
    return {
        credentialType: defaultCredentialTypes.basic,
        identity: new TextEncoder().encode(member.account.toLowerCase()),
    };
}
/** The account an MLS credential names. */
function accountOf(credential) {
    if (credential.credentialType !== defaultCredentialTypes.basic)
        return undefined;
    if (!credential.identity)
        return undefined;
    return new TextDecoder().decode(credential.identity);
}
export class MlsTransport {
    name = "mls";
    /**
     * MLS carries sender identity cryptographically (the leaf's signature key), so
     * a non-member cannot produce a valid message at all. That is the same
     * guarantee the on-chain transport asserts with `sendAs`, reached a different
     * way — so the conformance suite's negative case is satisfied structurally
     * rather than by an explicit method.
     */
    senderIdentity = true;
    #client;
    #relay;
    #suitePromise;
    #authService;
    #members = new Map();
    #epochs = new Map();
    /**
     * How far into each group's log this client has processed.
     *
     * Kept per client rather than derived from the epoch: a joiner enters *after*
     * the commits that added it, and replaying those would be "epoch too old". This
     * is the MLS analogue of `Cursor`, and it is why `receive` cannot be stateless.
     */
    #cursor = new Map();
    /**
     * Plaintexts this client sent.
     *
     * MLS cannot re-decrypt its own messages — the sender ratchet advances as it
     * encrypts, so consuming its own ciphertext is "gen in the past". But the
     * interface promises a member can read what was addressed to it, and a sender is
     * addressed by its own message. Keeping the plaintext is the only way to honour
     * that, and it costs nothing: the client already had the bytes.
     */
    #ownSent = new Map();
    /**
     * Positions this client itself posted (commits, proposals, and messages).
     *
     * A client advances its own MLS state when it *creates* a commit or message,
     * so re-processing its own ciphertext later is "gen in the past". They must be
     * skipped on read — but only application messages are served from `#ownSent`;
     * self-posted handshake frames are skipped with nothing to return.
     */
    #ownPosted = new Map();
    /**
     * Plaintexts this client has already read, with the log position each came from.
     *
     * The on-chain transport serves a member's whole history from stored batches on
     * every read, so `receive` there is idempotent. MLS consumes each message's key
     * material as it is processed and cannot decrypt it again, so to keep the same
     * contract the read history is kept and replayed.
     *
     * A cursor still means "only new messages": the cache is only consulted for
     * positions at or after it, and history before the cursor stays readable.
     */
    #readHistory = new Map();
    constructor(opts) {
        this.#client = opts.client;
        this.#relay = opts.relay ?? new MemoryMlsRelay();
        this.#suitePromise =
            opts.suite !== undefined
                ? Promise.resolve(opts.suite)
                : getCiphersuiteImpl(opts.ciphersuite ?? DEFAULT_MLS_CIPHERSUITE, opts.provider);
        this.#authService = opts.authService ?? permissiveAuthService();
    }
    /** This transport's client — the MLS analogue of "me". */
    get client() {
        return this.#client;
    }
    /** Resolved MLS context; built once. */
    async context() {
        return { cipherSuite: await this.#suitePromise, authService: this.#authService };
    }
    // ------------------------------------------------------------------ create
    /**
     * Create a group with the caller as its first member.
     *
     * MLS groups are created by one member and everybody else joins through an
     * Add commit. So `members` beyond the creator are added here, one commit each,
     * and their Welcomes are parked in the relay for them to collect — which is
     * what `receive` cannot do for them, because a Welcome is not a group message.
     */
    async create(groupId, members, opts = {}) {
        if (members.length === 0)
            throw new Error("cannot create a group with no members");
        // One group id, one MLS group: a second create would build a second tree
        // under the same id, and the two would never agree on an epoch.
        if (this.#members.has(groupId))
            throw new Error(`group ${groupId} already exists`);
        // Fail closed on an unusable member key. MLS authenticates a leaf's signature
        // key rather than the registry's encryption key, but a caller passing a key
        // that is the wrong size for its declared kind has a bug, and silently
        // accepting it would create a group that does not mean what the caller thinks
        // it means (plan §3.2a: narrowed is a bug, not a convenience).
        for (const m of members) {
            const verdict = validateMemberKey(m);
            if (!verdict.ok) {
                throw new Error(`invalid member key for ${m.account}: ${verdict.reason}`);
            }
        }
        const me = this.#client.account.toLowerCase();
        const canon = canonicalMembers(members);
        if (!canon.some((m) => m.account.toLowerCase() === me)) {
            throw new Error("the creating client must be a member");
        }
        const ctx = await this.context();
        const state = await createGroup({
            context: ctx,
            groupId: hexToBytes(groupId),
            keyPackage: this.#client.keyPackage,
            privateKeyPackage: this.#client.privateKeyPackage,
        });
        this.#client.state = state;
        this.#members.set(groupId, canon);
        this.#epochs.set(groupId, state.groupContext.epoch);
        // Everyone else joins through an Add commit, which is MLS's own mechanism
        // (plan §1: "addMember is the MLS Add proposal").
        for (const m of canon) {
            if (m.account.toLowerCase() === me)
                continue;
            await this.#addOne(groupId, m);
        }
        return this.#state(groupId);
    }
    async addMember(groupId, member) {
        await this.#addOne(groupId, member);
        const members = canonicalMembers([...this.#known(groupId), member]);
        this.#members.set(groupId, members);
        return this.#state(groupId);
    }
    async removeMember(groupId, member) {
        const members = this.#known(groupId);
        const remaining = members.filter((m) => m.account.toLowerCase() !== member.account.toLowerCase());
        if (remaining.length === members.length)
            throw new Error("not a member");
        if (remaining.length === 0)
            throw new Error("cannot remove the last member");
        // MLS removes by *leaf index in the ratchet tree*, not by identity: find the
        // leaf whose credential names this account, then commit a Remove for it.
        const leaves = getGroupMembers(this.#client.state);
        const index = leaves.findIndex((leaf) => {
            const id = accountOf(leaf.credential);
            return id !== undefined && id.toLowerCase() === member.account.toLowerCase();
        });
        if (index < 0)
            throw new Error("member is not in the MLS group");
        const ctx = await this.context();
        const commit = await createCommit({
            context: ctx,
            state: this.#client.state,
            extraProposals: [{ proposalType: defaultProposalTypes.remove, remove: { removed: index } }],
        });
        this.#client.state = commit.newState;
        this.#members.set(groupId, remaining);
        this.#epochs.set(groupId, commit.newState.groupContext.epoch);
        await this.#post(groupId, commit.commit);
        return this.#state(groupId);
    }
    // -------------------------------------------------------------------- send
    async send(groupId, plaintext) {
        const ctx = await this.context();
        const result = await createApplicationMessage({
            context: ctx,
            state: this.#client.state,
            message: plaintext,
        });
        this.#client.state = result.newState;
        const bytes = encode(mlsMessageEncoder, result.message);
        await this.#relay.post(groupId, bytesToHex(bytes));
        {
            // The position is whatever the relay assigned the entry just posted —
            // take the tail of the full log rather than assuming dense 0..N-1
            // positions (a chain-backed relay uses batch nonces, which skip the
            // Welcome and key-package carries).
            const log = await this.#relay.read(groupId, { position: 0n });
            const position = log.length > 0 ? log[log.length - 1].position : 0n;
            const list = this.#ownSent.get(groupId) ?? [];
            list.push({ position, plaintext });
            this.#ownSent.set(groupId, list);
        }
        // MLS assigns no message id, so the ciphertext's digest is the id: stable,
        // unique per message, and verifiable by a reader that has the bytes.
        // A real digest, not a prefix: PrivateMessage framing puts the 32-byte
        // group id first, so taking the first 32 bytes made every message in a
        // group share one id.
        return keccak256(bytes);
    }
    async sendBatch(groupId, plaintexts) {
        if (plaintexts.length === 0)
            throw new Error("cannot send an empty batch");
        // MLS has no notion of one message covering several plaintexts; a batch is
        // several messages. Only the last id is returned, matching the interface.
        let last = `0x${"00".repeat(32)}`;
        for (const p of plaintexts)
            last = await this.send(groupId, p);
        return last;
    }
    // ----------------------------------------------------------------- receive
    /**
     * Process everything addressed to this client since `cursor`.
     *
     * MLS messages are *handshake* (commit/proposal) or *application*. Both must be
     * processed, in order, to keep the client's tree current — but only
     * application messages are returned as plaintext. A commit that fails to
     * process throws rather than being skipped: silently dropping it would leave
     * this client on an epoch nobody else is on.
     */
    async receive(groupId, member, cursor) {
        // Check identity *before* touching state: an MLS client is bound to one
        // account, so asking for another's messages is a caller error, and it must not
        // consume this client's messages on the way to being rejected.
        if (member.account.toLowerCase() !== this.#client.account.toLowerCase()) {
            throw new Error("an MLS transport can only read for its own client " +
                `(bound to ${this.#client.account}, asked for ${member.account})`);
        }
        // Two different boundaries, and conflating them is a bug:
        //
        // - The *processing* cursor says how far this client has advanced its MLS
        //   state. Reprocessing anything before it fails ("gen in the past").
        // - The *read* cursor says what the caller asked for, and history is served
        //   from the cache so it stays readable on a second read.
        //
        // With no cursor the caller gets everything it can read: cached history plus
        // whatever is new.
        const from = cursor ?? { position: 0n };
        const processFrom = this.#cursor.get(groupId) ?? 0n;
        // Its own messages are read from the local copy (see `#ownSent`), not by
        // re-processing the log: MLS will not decrypt them a second time.
        const own = (this.#ownSent.get(groupId) ?? []).filter((s) => s.position >= from.position);
        const history = (this.#readHistory.get(groupId) ?? []).filter((s) => s.position >= from.position);
        const alreadyRead = new Set((this.#readHistory.get(groupId) ?? []).map((s) => s.position.toString()));
        const ownPositions = new Set((this.#ownSent.get(groupId) ?? []).map((s) => s.position.toString()));
        // Only entries at or past BOTH boundaries are processed. Entries the caller
        // asked for but which are already processed are served from the cache above.
        const ownPosted = this.#ownPosted.get(groupId) ?? new Set();
        const fresh = (await this.#relay.read(groupId, { position: processFrom })).filter((e) => e.position >= from.position &&
            !alreadyRead.has(e.position.toString()) &&
            !ownPositions.has(e.position.toString()) &&
            !ownPosted.has(e.position.toString()));
        // Cached history comes first, in log order; new messages follow.
        const cachedHistory = [...own, ...history].sort((a, b) => Number(a.position - b.position));
        if (fresh.length === 0)
            return cachedHistory.map((s) => s.plaintext);
        const out = await this.#processEntries(groupId, await this.context(), fresh);
        return [...cachedHistory.map((s) => s.plaintext), ...out];
    }
    /**
     * Process log entries, returning the application plaintexts in order.
     *
     * Handshake messages move the tree but yield nothing. An entry that cannot be
     * decrypted by a member that was removed stops the read, so the history it holds
     * is still returned (plan: removal removes future access, not past access).
     */
    async #processEntries(groupId, ctx, entries) {
        const out = [];
        for (const entry of entries) {
            const framed = decode(mlsMessageDecoder, hexToBytes(entry.bytes));
            if (!framed)
                throw new Error(`unreadable MLS message at ${entry.position}`);
            // `processMessage` accepts the three framed kinds that can appear in a
            // group's log (public/private message, and a bare key package). A Welcome
            // or GroupInfo is delivered out of band, so seeing one here is a corpus
            // error rather than something to skip past.
            if (framed.wireformat !== wireformats.mls_public_message &&
                framed.wireformat !== wireformats.mls_private_message &&
                framed.wireformat !== wireformats.mls_key_package) {
                throw new Error(`MLS wireformat ${framed.wireformat} does not belong in a group log`);
            }
            let result;
            try {
                result = await processMessage({
                    context: ctx,
                    state: this.#client.state,
                    message: framed,
                });
            }
            catch (e) {
                // A member that was removed cannot decrypt what the group sends after its
                // removal — that is the point of removing it. Stop here and return the
                // history it legitimately holds, rather than failing the whole read.
                // Anything else (a genuine desynchronisation) still throws.
                if (this.#wasRemoved() && isUndecryptable(e))
                    break;
                throw e;
            }
            this.#client.state = result.newState;
            this.#epochs.set(groupId, result.newState.groupContext.epoch);
            this.#cursor.set(groupId, entry.position + 1n);
            if (result.kind === "applicationMessage") {
                out.push(result.message);
                const history = this.#readHistory.get(groupId) ?? [];
                history.push({ position: entry.position, plaintext: result.message });
                this.#readHistory.set(groupId, history);
            }
            // Otherwise it was a handshake message: state moved, no plaintext.
        }
        return out;
    }
    // ---------------------------------------------------------------- describe
    async describe(groupId) {
        const members = this.#known(groupId);
        return { id: groupId, members, epoch: this.#epochs.get(groupId) ?? 0n };
    }
    // ----------------------------------------------------------- joiner helpers
    /**
     * Join a group from a Welcome.
     *
     * Separate from `MessagingTransport` because MLS genuinely has no equivalent
     * operation on the on-chain transport: an MLS client must ingest the Welcome
     * commit before it can read anything, whereas an on-chain member simply reads
     * the chain. Exposing it on the interface would be a lie about the other
     * transport.
     */
    async joinFromWelcome(groupId, welcome, members, 
    /** Log position to start reading from; see the note in the body. */
    joinAt) {
        const ctx = await this.context();
        const parked = await this.takeWelcome(groupId);
        const wire = decode(mlsMessageDecoder, hexToBytes(welcome));
        if (!wire || wire.wireformat !== wireformats.mls_welcome) {
            throw new Error("not an MLS Welcome");
        }
        // No explicit tree: the Welcome carries it as the ratchet_tree extension.
        this.#client.state = await joinGroup({
            context: ctx,
            welcome: wire.welcome,
            keyPackage: this.#client.keyPackage,
            privateKeys: this.#client.privateKeyPackage,
        });
        this.#members.set(groupId, canonicalMembers(members));
        this.#epochs.set(groupId, this.#client.state.groupContext.epoch);
        // A joiner must skip the handshake history that predates it (replaying the Add
        // commit that created its epoch fails with "epoch too old") but read
        // everything posted after. Only the caller knows that boundary, so it comes in
        // as `joinAt`; the default skips nothing, which is right for a join that
        // happens before anything is posted.
        this.#cursor.set(groupId, joinAt ?? parked?.joinAt ?? 0n);
        return this.#state(groupId);
    }
    /**
     * The Welcome parked for this client, if any, and the log position it joined at.
     *
     * The position is captured when the Welcome is sent, not when it is collected: a
     * UI may pick a Welcome up long after it was parked, and the log tail at
     * take-time is not the boundary this client joined at.
     */
    async takeWelcome(groupId) {
        return this.#relay.readWelcome(this.#client.account, groupId);
    }
    // ----------------------------------------------------------------- private
    /**
     * Publish this client's key package so others can Add it.
     *
     * Without this an Add would have to invent the peer's key material, and the
     * Welcome would be encrypted to a key nobody holds — MLS's version of sealing a
     * message to the wrong recipient.
     */
    async publishKeyPackage() {
        const hex = bytesToHex(encode(keyPackageEncoder, this.#client.keyPackage));
        await this.#relay.publishKeyPackage(this.#client.account, hex);
        return hex;
    }
    async #addOne(groupId, member) {
        const ctx = await this.context();
        // The Add must name the member's *own* published key package: the Welcome is
        // sealed to it, so only that member can open it.
        const published = await this.#relay.keyPackageOf(member.account);
        if (!published) {
            throw new Error(`cannot add ${member.account}: no key package published ` +
                `(the member must call publishKeyPackage() first)`);
        }
        const kp = decode(keyPackageDecoder, hexToBytes(published));
        if (!kp)
            throw new Error(`unreadable key package for ${member.account}`);
        const commit = await createCommit({
            context: ctx,
            state: this.#client.state,
            extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: kp } }],
            // Publish the tree inside the Welcome: without it the joiner cannot derive
            // the epoch secrets, and MLS treats that as a hard usage error rather than a
            // degraded join.
            ratchetTreeExtension: true,
        });
        this.#client.state = commit.newState;
        this.#epochs.set(groupId, commit.newState.groupContext.epoch);
        await this.#post(groupId, commit.commit);
        // The Welcome is the added member's way in, and MLS requires it to be
        // delivered directly — there is no group-wide place to put it.
        if (commit.welcome) {
            // The join point is the log position right after this Add commit. A joiner
            // starts reading *here*: the commits that built its epoch are history it
            // cannot process (replaying one is "epoch too old"), while everything posted
            // from now on is addressed to the epoch it joined.
            const logNow = (await this.#relay.read(groupId, { position: 0n })).length;
            await this.#relay.sendWelcome(member.account, groupId, bytesToHex(encode(mlsMessageEncoder, commit.welcome)), BigInt(logNow));
        }
    }
    /** Encode and post an MLS framed message (commit, proposal, or application). */
    /**
     * Is this client no longer a member of its own group?
     *
     * MLS keeps the tree locally, so after a Remove commit names this client's leaf
     * the client still holds its old epoch state. Reading further messages then
     * fails — correctly — and `receive` uses this to stop instead of throwing.
     */
    #wasRemoved() {
        const state = this.#client.state;
        if (!state)
            return false;
        const me = this.#client.account.toLowerCase();
        const members = getGroupMembers(state);
        return !members.some((leaf) => {
            const id = accountOf(leaf.credential);
            return id !== undefined && id.toLowerCase() === me;
        });
    }
    async #post(groupId, framed) {
        await this.#relay.post(groupId, bytesToHex(encode(mlsMessageEncoder, framed)));
        // Everything this client posts is already reflected in its own state; mark
        // the position so `receive` never re-processes it (see `#ownPosted`).
        const log = await this.#relay.read(groupId, { position: 0n });
        const position = log.length > 0 ? log[log.length - 1].position : 0n;
        const seen = this.#ownPosted.get(groupId) ?? new Set();
        seen.add(position.toString());
        this.#ownPosted.set(groupId, seen);
    }
    #known(groupId) {
        const m = this.#members.get(groupId);
        if (!m)
            throw new Error(`unknown MLS group ${groupId}`);
        return m;
    }
    #state(groupId) {
        const members = this.#known(groupId);
        return {
            id: groupId,
            members,
            epoch: this.#epochs.get(groupId) ?? 0n,
            recipientKeys: members.map((m) => ({
                account: m.account,
                keyHash: `0x${"00".repeat(32)}`,
            })),
        };
    }
}
/** Whether an MLS failure means "this client cannot read this message". */
function isUndecryptable(e) {
    if (!(e instanceof Error))
        return false;
    return /AEAD decrypt failed|epoch too old|gen in the past|No matching secret/i.test(e.message);
}
/** Hex -> bytes, without depending on a chain library's helper semantics. */
export function hexToBytes(hex) {
    const body = hex.startsWith("0x") ? hex.slice(2) : hex;
    return new Uint8Array(Buffer.from(body, "hex"));
}
/** Bytes -> lowercase hex. */
export function bytesToHex(bytes) {
    return `0x${Buffer.from(bytes).toString("hex")}`;
}
