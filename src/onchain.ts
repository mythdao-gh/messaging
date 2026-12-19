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
import { AbiCoder, Interface } from "ethers";
import type { Address, Hex, ReadProvider, WriteSigner } from "@mythdao/contract-api";
import type {
  Cursor,
  GroupDescriptor,
  GroupId,
  GroupState,
  Member,
  MessageId,
  MessagingTransport,
} from "./types.js";
import {
  batchShapeErrors,
  canonicalMembers,
  memberKeyHash,
  membershipRoot,
  sealBatch,
  type BatchHeader,
} from "./batch.js";
import { isAuthorizedSender, validateMemberKey, type KeyVerdict, type SealedEntry } from "./keys.js";
import { resolveBatch, type KeyRegistryReader } from "./recipients.js";

const GROUP_ABI = new Interface([
  "function createGroup(bytes32 groupId,bytes32 membershipRoot,(address account,bytes32 kindId,bytes pubkey)[] members)",
  "function setMembership(bytes32 groupId,uint64 expectedEpoch,bytes32 membershipRoot,(address account,bytes32 kindId,bytes pubkey)[] members,bytes32 callerKeyHash)",
  "function commitBatch(bytes32 groupId,uint64 expectedEpoch,bytes32 commitment,address author,bytes32 callerKeyHash) returns (uint64)",
  "function groupOf(bytes32 groupId) view returns ((bytes32 membershipRoot,uint64 epoch,uint64 batchCount,bool exists))",
  "function membersOf(bytes32 groupId) view returns ((address account,bytes32 kindId,bytes pubkey)[])",
  "function commitOf(bytes32 groupId,uint64 nonce) view returns ((bytes32 groupId,bytes32 commitment,bytes32 membershipRoot,uint64 epoch,uint64 nonce,address author,address writer))",
  "function isMemberKey(bytes32 groupId,bytes32 keyHash) view returns (bool)",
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
function explain(error: unknown): Error {
  const e = error as { data?: string; info?: { error?: { data?: string } }; message?: string };
  const data = e?.data ?? e?.info?.error?.data;
  if (typeof data === "string" && data.length >= 10) {
    try {
      const parsed = GROUP_ERRORS.parseError(data);
      if (parsed) return new Error(`${parsed.name}${parsed.args?.length ? `(${parsed.args.join(",")})` : ""}`);
    } catch {
      /* fall through to the original error */
    }
  }
  return e instanceof Error ? e : new Error(String(error));
}

/** A serialized batch as it lives in calldata (plan §3.1). */
export interface WireBatch {
  header: BatchHeader;
  entries: SealedEntry[];
}

const WIRE_TUPLE =
  "tuple(bytes32 groupId,uint256 epoch,bytes32 membershipRoot,uint256 nonce,tuple(uint256 messageIndex,bytes32 keyHash,address account,bytes ciphertext)[])";

/** Encode a sealed batch for calldata. */
export function encodeWireBatch(batch: { header: BatchHeader; entries: readonly SealedEntry[] }): Hex {
  return coder.encode(
    [WIRE_TUPLE],
    [[
      batch.header.groupId,
      batch.header.epoch,
      batch.header.membershipRoot,
      batch.header.nonce,
      batch.entries.map((e) => [BigInt(e.messageIndex), e.keyHash, e.account, e.ciphertext]),
    ]],
  ) as Hex;
}

/** Decode a batch a reader reconstructed from calldata. */
export function decodeWireBatch(data: Hex): WireBatch {
  const decoded = coder.decode([WIRE_TUPLE], data);
  const t = decoded[0] as unknown as {
    groupId: string; epoch: bigint; membershipRoot: string; nonce: bigint;
    [index: number]: { messageIndex: bigint; keyHash: string; account: string; ciphertext: string }[];
  };
  return {
    header: {
      groupId: t.groupId as Hex,
      epoch: BigInt(t.epoch),
      membershipRoot: t.membershipRoot as Hex,
      nonce: BigInt(t.nonce),
    },
    entries: (t[4] ?? []).map((e) => ({
      messageIndex: Number(e.messageIndex),
      keyHash: e.keyHash as Hex,
      account: e.account as Address,
      ciphertext: e.ciphertext as Hex,
    })),
  };
}

export interface OnChainTransportOptions {
  /** The one group registry every group lives in (plan §3.1). */
  registry: Address;
  /** Submits writes (pays gas; not necessarily the author). */
  signer: WriteSigner;
  provider: ReadProvider;
  chainId: number;
  /** The member this process acts as; its key hash proves membership on write. */
  me: Member;
  /** Produce a ciphertext for one recipient. Omit for a read-only transport. */
  seal?: (to: Member, plaintext: Uint8Array) => Promise<Hex>;
  /** Open a ciphertext addressed to this member. */
  open?: (ciphertext: Hex) => Promise<Uint8Array>;
  /**
   * Fetch a batch's calldata for a given nonce. The transport verifies it
   * against the stored commitment, so this can be any source (an RPC tx lookup,
   * a log scan, an indexer) — the commitment is what makes it trustworthy.
   */
  fetchBatch?: (groupId: GroupId, nonce: bigint) => Promise<WireBatch>;
  /**
   * Resolve recipient keys at send time (plan §3.2a). Supply the `KeyRegistry`
   * client so a batch is sealed to each member's *current* key and refused if any
   * is missing, revoked, or the wrong size for its kind.
   *
   * Omitted only for tests and for read-only transports; a transport that seals
   * to `me`'s stored pubkeys without re-reading keeps whatever stale or invalid
   * key the member set happened to capture.
   */
  keys?: KeyRegistryReader;
}

interface OnChainGroup {
  membershipRoot: Hex;
  epoch: bigint;
  batchCount: bigint;
}

export class OnChainTransport implements MessagingTransport {
  readonly name = "ethereum" as const;
  /** This transport carries identity, so the conformance suite can drive the
   *  negative case through `sendAs`. */
  readonly senderIdentity = true;

  readonly #registry: Address;
  readonly #signer: WriteSigner;
  readonly #provider: ReadProvider;
  readonly #chainId: number;
  readonly #me: Member;
  readonly #seal?: OnChainTransportOptions["seal"];
  readonly #open?: OnChainTransportOptions["open"];
  readonly #fetchBatch?: OnChainTransportOptions["fetchBatch"];
  readonly #keys?: KeyRegistryReader;
  /** Wire batches this process posted, keyed groupId:nonce. A convenience for
   *  readers that posted the batch themselves; a production deployment supplies
   *  `fetchBatch` so any reader can reconstruct from chain. */
  readonly #posted = new Map<string, WireBatch>();

  constructor(opts: OnChainTransportOptions) {
    this.#registry = opts.registry;
    this.#signer = opts.signer;
    this.#provider = opts.provider;
    this.#chainId = opts.chainId;
    this.#me = opts.me;
    this.#seal = opts.seal;
    this.#open = opts.open;
    this.#fetchBatch = opts.fetchBatch;
    this.#keys = opts.keys;
  }

  get chainId(): number {
    return this.#chainId;
  }

  // ------------------------------------------------------------------ create

  async create(groupId: GroupId, members: Member[], opts: { epoch?: bigint } = {}): Promise<GroupState> {
    // Validate *before* touching the chain: a malformed key must fail the
    // batch, never be silently dropped (plan §3.2a).
    assertKeysValid(members);
    const canon = canonicalMembers(members);
    const root = membershipRoot(canon);

    const tx = await this.#signer
      .sendTransaction({
        to: this.#registry,
        data: GROUP_ABI.encodeFunctionData("createGroup", [groupId, root, encodeMembers(canon)]) as Hex,
      })
      .catch((e: unknown) => {
        throw explain(e);
      });
    await this.#wait(tx.hash);
    return this.#state(groupId, canon, opts.epoch ?? 0n);
  }

  async addMember(groupId: GroupId, member: Member): Promise<GroupState> {
    assertKeysValid([member]);
    const current = await this.#read(groupId);
    const next = canonicalMembers([...current, member]);
    return this.#setMembership(groupId, await this.#epoch(groupId), next);
  }

  async removeMember(groupId: GroupId, member: Member): Promise<GroupState> {
    const current = await this.#read(groupId);
    // Compare case-insensitively: the chain returns checksummed addresses while
    // callers may hold lowercase ones, and a mismatch here silently fails to
    // remove anyone.
    const same = (m: Member) =>
      m.account.toLowerCase() === member.account.toLowerCase() && m.kindId === member.kindId;
    const next = canonicalMembers(current.filter((m) => !same(m)));
    if (next.length === current.length) throw new Error("not a member");
    return this.#setMembership(groupId, await this.#epoch(groupId), next);
  }

  // -------------------------------------------------------------------- send

  async send(groupId: GroupId, plaintext: Uint8Array): Promise<MessageId> {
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
  async sendBatch(groupId: GroupId, plaintexts: readonly Uint8Array[]): Promise<MessageId> {
    return this.#sendMany(groupId, plaintexts, this.#me);
  }

  /** Send as an explicit member, so the conformance suite can test refusal. */
  async sendAs(sender: Member, groupId: GroupId, plaintext: Uint8Array): Promise<MessageId> {
    return this.#sendMany(groupId, [plaintext], sender);
  }

  async #sendMany(groupId: GroupId, plaintexts: readonly Uint8Array[], sender: Member): Promise<MessageId> {
    if (plaintexts.length === 0) throw new Error("cannot send an empty batch");

    const members = await this.#read(groupId);

    // The authorship decision is the shared, pure one; K-2 replaces it with a
    // proof about the same inputs. It is *checked*, not inferred from who paid,
    // which is what lets the writer change without a layout change.
    if (!isAuthorizedSender(members, sender)) throw new Error("sender is not a member");

    const canon = canonicalMembers(members);
    assertKeysValid(canon);

    // Re-read every recipient key from the registry at send time: the member set
    // stores key *hashes*, and a key may have been revoked or superseded since
    // the set was written (plan §3.2a). Fails closed, listing every bad member.
    const recipients = this.#keys
      ? await resolveBatch(canon, this.#keys)
      : canon.map((m) => ({ account: m.account, kindId: m.kindId, pubkey: m.pubkey, keyHash: memberKeyHash(m) }));

    if (!this.#seal) throw new Error("transport has no `seal`; cannot produce ciphertexts");
    const seal = this.#seal;
    const entries: SealedEntry[] = [];
    for (let i = 0; i < plaintexts.length; i++) {
      const plaintext = plaintexts[i]!;
      for (const r of recipients) {
        const to: Member = { account: r.account, kindId: r.kindId, pubkey: r.pubkey };
        entries.push({ messageIndex: i, keyHash: r.keyHash, account: r.account, ciphertext: await seal(to, plaintext) });
      }
    }

    // Atomic rejection (plan §5 M-3): every message must reach every member.
    const shape = batchShapeErrors(entries, recipients.length, plaintexts.length);
    if (shape.length > 0) throw new Error(`refusing a malformed batch: ${shape.join("; ")}`);

    const group = await this.#group(groupId);
    const sealed = sealBatch(
      { groupId, epoch: group.epoch, membershipRoot: group.membershipRoot, nonce: group.batchCount },
      entries,
    );

    const tx = await this.#signer.sendTransaction({
      to: this.#registry,
      data: GROUP_ABI.encodeFunctionData("commitBatch", [
        groupId,
        group.epoch,
        sealed.commitment,
        sender.account,
        memberKeyHash(this.#me),
      ]) as Hex,
    });
    await this.#wait(tx.hash);
    this.#posted.set(`${groupId}:${group.batchCount}`, { header: sealed.header, entries: sealed.entries });
    // The message id is the commitment: it identifies the batch and is what a
    // reader verifies reconstructed calldata against.
    return sealed.commitment;
  }

  // ----------------------------------------------------------------- receive

  async receive(groupId: GroupId, member: Member, cursor?: Cursor): Promise<Uint8Array[]> {
    const group = await this.#group(groupId);
    const keyHash = memberKeyHash(member);
    const from = cursor?.position ?? 0n;
    const out: Uint8Array[] = [];

    if (!this.#open) throw new Error("transport has no `open`; cannot read ciphertexts");
    const open = this.#open;
    const fetch = this.#fetchBatch ?? ((g: GroupId, n: bigint) => this.#postedBatch(g, n));

    for (let nonce = from; nonce < group.batchCount; nonce++) {
      const wire = await fetch(groupId, nonce);
      // Verify what we fetched against the stored commitment — the calldata is
      // not trusted just because it came from a block.
      const commitment = await this.#commitment(groupId, nonce);
      const recomputed = sealBatch(wire.header, wire.entries).commitment;
      if (recomputed !== commitment) {
        throw new Error(`batch ${nonce} does not match its commitment`);
      }

      // One batch may carry several messages (M-3). Reassemble them in index
      // order so the reader sees the sends in the order the author made them,
      // not the order the entries happen to be sorted in.
      const byMessage = new Map<number, SealedEntry[]>();
      for (const entry of wire.entries) {
        const bucket = byMessage.get(entry.messageIndex);
        if (bucket) bucket.push(entry);
        else byMessage.set(entry.messageIndex, [entry]);
      }
      for (const index of [...byMessage.keys()].sort((a, b) => a - b)) {
        for (const entry of byMessage.get(index)!) {
          if (entry.keyHash === keyHash) out.push(await open(entry.ciphertext));
        }
      }
    }
    return out;
  }

  // ----------------------------------------------------------------- describe

  async describe(groupId: GroupId): Promise<GroupDescriptor> {
    return { id: groupId, members: await this.#read(groupId), epoch: await this.#epoch(groupId) };
  }

  // ------------------------------------------------------------------ helpers

  async #setMembership(groupId: GroupId, expectedEpoch: bigint, next: Member[]): Promise<GroupState> {
    const root = membershipRoot(next);
    const tx = await this.#signer
      .sendTransaction({
        to: this.#registry,
        data: GROUP_ABI.encodeFunctionData("setMembership", [
          groupId,
          expectedEpoch,
          root,
          encodeMembers(next),
          memberKeyHash(this.#me),
        ]) as Hex,
      })
      .catch((e: unknown) => {
        throw explain(e);
      });
    await this.#wait(tx.hash);
    return this.#state(groupId, next, expectedEpoch + 1n);
  }

  #state(groupId: GroupId, members: Member[], epoch: bigint): GroupState {
    return {
      id: groupId,
      members,
      epoch,
      recipientKeys: members.map((m) => ({ account: m.account, keyHash: memberKeyHash(m) })),
    };
  }

  /** The member set as the chain records it. */
  async #read(groupId: GroupId): Promise<Member[]> {
    const result = GROUP_ABI.decodeFunctionResult(
      "membersOf",
      await this.#provider.call({
        to: this.#registry,
        data: GROUP_ABI.encodeFunctionData("membersOf", [groupId]) as Hex,
      }),
    );
    const records = result[0] as { account: Address; kindId: Hex; pubkey: Hex }[];
    return records.map((r) => ({ account: r.account, kindId: r.kindId, pubkey: r.pubkey }));
  }

  async #group(groupId: GroupId): Promise<OnChainGroup> {
    const result = GROUP_ABI.decodeFunctionResult(
      "groupOf",
      await this.#provider.call({
        to: this.#registry,
        data: GROUP_ABI.encodeFunctionData("groupOf", [groupId]) as Hex,
      }),
    );
    const g = result[0];
    return { membershipRoot: g.membershipRoot as Hex, epoch: BigInt(g.epoch), batchCount: BigInt(g.batchCount) };
  }

  async #epoch(groupId: GroupId): Promise<bigint> {
    return (await this.#group(groupId)).epoch;
  }

  async #commitment(groupId: GroupId, nonce: bigint): Promise<Hex> {
    const result = GROUP_ABI.decodeFunctionResult(
      "commitOf",
      await this.#provider.call({
        to: this.#registry,
        data: GROUP_ABI.encodeFunctionData("commitOf", [groupId, nonce]) as Hex,
      }),
    );
    return (result[0] as { commitment: Hex }).commitment;
  }

  async #postedBatch(groupId: GroupId, nonce: bigint): Promise<WireBatch> {
    const b = this.#posted.get(`${groupId}:${nonce}`);
    if (!b) throw new Error(`no batch ${nonce} for ${groupId} (supply \`fetchBatch\` to read others' batches)`);
    return b;
  }

  async #wait(hash: string) {
    const r = await this.#provider.waitForTransaction(hash);
    if (r && r.status !== 1) throw new Error("transaction reverted");
    return r;
  }
}

/** Encode members for the ABI's member-record tuple. */
function encodeMembers(members: readonly Member[]): [string, string, string][] {
  return members.map((m) => [m.account, m.kindId, m.pubkey]);
}

/** Validate every member key, failing the whole operation on any bad one. */
export function assertKeysValid(members: readonly Pick<Member, "kindId" | "pubkey">[]): void {
  const bad = members
    .map((m) => ({ m, v: validateMemberKey(m) }))
    .filter((x): x is { m: Pick<Member, "kindId" | "pubkey">; v: Extract<KeyVerdict, { ok: false }> } => !x.v.ok);
  if (bad.length) {
    throw new Error(
      `invalid member key: ${bad.map((x) => `${x.m.pubkey.slice(0, 10)}… (${x.v.reason})`).join(", ")}`,
    );
  }
}