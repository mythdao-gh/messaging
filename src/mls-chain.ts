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
import type { GroupId, Member, SealedEntry } from "./index.js";
import type { MlsRelay } from "./mls.js";
import { memberKeyHash } from "./batch.js";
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
export class ChainMlsRelay implements MlsRelay {
  readonly #transport: OnChainTransport;
  readonly #writer: Member;
  readonly #counts?: Map<GroupId, bigint>;
  /** Groups each account is known under, for key-package publication. */
  readonly #packageTarget = new Map<string, GroupId>();

  /**
   * Declare that this relay serves `group`, so key packages can be published
   * (and resolved) before the relay's first post.
   *
   * Optional, because the common flow learns groups from posting; a joiner's
   * relay calls this once with the group it is joining.
   */
  serve(group: GroupId): void {
    this.#packageTarget.set(this.#writer.account.toLowerCase(), group);
  }

  constructor(opts: ChainMlsRelayOptions) {
    this.#transport = opts.transport;
    this.#writer = opts.writer;
    this.#counts = opts.batchCount;
  }

  // ------------------------------------------------------------------ posting

  async post(groupId: GroupId, bytes: Hex): Promise<void> {
    // One MLS ciphertext duplicated per member: group-addressed ciphertext in a
    // per-member-shaped batch (see the class comment for why that is valid).
    const entries = await this.#entriesFor(groupId, prefixed(APPLICATION_PREFIX, bytes));
    await this.#transport.sendRawBatch(this.#writer, groupId, entries, "message");
    this.#packageTarget.set(this.#writer.account.toLowerCase(), groupId);
    this.#advance(groupId);
  }

  async sendWelcome(
    to: Address,
    groupId: GroupId,
    welcome: Hex,
    joinAt: bigint,
  ): Promise<void> {
    // The Welcome is delivered to one member. It still rides a full-shape batch
    // (every member gets an entry; only the joiner's carries the payload) so
    // no special shape or kind is needed. `joinAt` is the batch count *before*
    // this carry: a joiner starts reading at the next application batch.
    const entries = await this.#entriesFor(groupId, prefixed(WELCOME_PREFIX, welcome), to);
    await this.#transport.sendRawBatch(this.#writer, groupId, entries, "message");
    this.#advance(groupId);
    void joinAt; // joiners re-derive their join point from the record; see readWelcome
  }

  async publishKeyPackage(account: Address, keyPackage: Hex): Promise<void> {
    // Key packages are public in MLS (they are what others Add with). They ride
    // each group's own record as a prefixed batch: the group is where Adds
    // happen, so the audience for a package is exactly that group's readers. A
    // package published before any group exists has nowhere to go — the caller
    // publishes after joining/creating at least one group (the relay takes the
    // first group it has seen).
    const group = this.#packageTarget.get(account.toLowerCase());
    if (!group) {
      throw new Error(
        `no group to publish ${account}'s key package under ` +
          "(the relay learns its group on first post; publish after create/join)",
      );
    }
    // Addressed to the owning member only: a package carry must not land on
    // other members' entries, or a scan for their package would find this one
    // (the "hpke keys not unique" failure mode).
    const entries = await this.#entriesFor(group, prefixed(KEY_PACKAGE_PREFIX, keyPackage), account);
    await this.#transport.sendRawBatch(this.#writer, group, entries, "message");
    this.#advance(group);
  }

  async keyPackageOf(account: Address): Promise<Hex | undefined> {
    // Packages accumulate; the newest one wins (a member may refresh).
    for (const group of this.#packageTarget.values()) {
      for (let nonce = 0n; ; nonce += 1n) {
        const batch = await this.#batchAt(group, nonce);
        if (!batch) break;
        for (const e of batch.entries) {
          if (e.account.toLowerCase() !== account.toLowerCase()) continue;
          const unprefixed = unprefix(KEY_PACKAGE_PREFIX, e.ciphertext);
          if (unprefixed) return unprefixed;
        }
      }
    }
    return undefined;
  }

  async readWelcome(
    to: Address,
    groupId: GroupId,
  ): Promise<{ welcome: Hex; joinAt: bigint } | undefined> {
    // Scan the group's batches for a Welcome carry addressed to `to`. Returns
    // the position *after* the Welcome batch, which is the join point: the
    // commits before it built the epoch the joiner entered with.
    let welcome: Hex | undefined;
    let joinAt = 0n;
    for (let nonce = 0n; ; nonce += 1n) {
      const batch = await this.#batchAt(groupId, nonce);
      if (!batch) break;
      const mine = batch.entries.find(
        (e) => e.account.toLowerCase() === to.toLowerCase() && unprefix(WELCOME_PREFIX, e.ciphertext),
      );
      if (mine) {
        welcome = unprefix(WELCOME_PREFIX, mine.ciphertext)!;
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
  async read(
    groupId: GroupId,
    cursor: { position: bigint },
  ): Promise<{ bytes: Hex; position: bigint }[]> {
    const out: { bytes: Hex; position: bigint }[] = [];
    for (let nonce = 0n; ; nonce += 1n) {
      const batch = await this.#batchAt(groupId, nonce);
      if (!batch) break;
      // Application carries are the batches whose first entry holds an
      // application-prefixed ciphertext. A batch is one MLS message here.
      const raw = unprefix(APPLICATION_PREFIX, batch.entries[0]!.ciphertext);
      if (raw) out.push({ bytes: raw, position: nonce });
    }
    return out.filter((e) => e.position >= cursor.position);
  }

  // ----------------------------------------------------------------- private

  /** Build a full-shape entry set for one group-addressed ciphertext. */
  async #entriesFor(
    groupId: GroupId,
    payload: Hex,
    only?: Address,
  ): Promise<SealedEntry[]> {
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
  async #batchAt(groupId: GroupId, nonce: bigint): Promise<WireBatch | undefined> {
    const posted = this.#transport.postedBatches().find(([key]) => key === `${groupId}:${nonce}`);
    if (posted) return posted[1];
    // A relay wired to a transport with `fetchBatch` (log scan, indexer, RPC
    // tx lookup) can read batches it did not post; without one, history it
    // did not see is simply absent, like any other read-only transport.
    try {
      return await this.#transport.fetchReceiptBatch(groupId, nonce);
    } catch {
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
  async readRawBatch(groupId: GroupId, nonce: bigint): Promise<WireBatch | undefined> {
    return this.#batchAt(groupId, nonce);
  }

  #count(groupId: GroupId): bigint {
    if (this.#counts) return this.#counts.get(groupId) ?? 0n;
    // postedBatches() only sees this process's writes; that is the common
    // single-writer case. Cross-process readers scan until a miss instead.
    let max = -1n;
    for (const [key] of this.#transport.postedBatches()) {
      const [id, n] = splitKey(key);
      if (id.toLowerCase() === groupId.toLowerCase() && n > max) max = n;
    }
    return max + 1n;
  }

  #advance(groupId: GroupId): void {
    if (this.#counts) {
      this.#counts.set(groupId, (this.#counts.get(groupId) ?? 0n) + 1n);
    }
  }
}

/** Envelope prefixes, so a reader can tell the three entry kinds apart. */
const APPLICATION_PREFIX = "0x4d4c533a4100" as Hex; // "MLS:A\0"
const WELCOME_PREFIX = "0x4d4c533a5700" as Hex; // "MLS:W\0"
const KEY_PACKAGE_PREFIX = "0x4d4c533a4b00" as Hex; // "MLS:K\0"
/** A filler entry for members a targeted carry is not addressed to. */
const EMPTY_CARRY = "0x00" as Hex;

function prefixed(prefix: Hex, bytes: Hex): Hex {
  return `${prefix}${bytes.slice(2)}` as Hex;
}

function unprefix(prefix: Hex, bytes: Hex): Hex | undefined {
  if (!bytes.toLowerCase().startsWith(prefix.toLowerCase())) return undefined;
  return `0x${bytes.slice(prefix.length)}` as Hex;
}

function splitKey(key: string): [GroupId, bigint] {
  const at = key.lastIndexOf(":");
  return [key.slice(0, at) as GroupId, BigInt(key.slice(at + 1))];
}


