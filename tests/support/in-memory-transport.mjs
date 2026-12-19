/**
 * Reference in-memory transport.
 *
 * Not a shipping transport: it exists so the conformance suite has a known-good
 * implementation to be checked against, and so the on-chain and MLS transports
 * have a behavioural oracle for edge cases (epoch bumps, removal, empty
 * batches). It models the plan's semantics and nothing else — no encryption, no
 * persistence, no gas.
 */
import { canonicalMembers, memberKeyHash, isAuthorizedSender, validateMemberKey } from "@mythdao/messaging";

export class InMemoryTransport {
  name = "ethereum"; // semantics follow the on-chain transport (plan §3)
  #groups = new Map();
  #inboxes = new Map(); // groupId -> Array<{ epoch, entries: {account,keyHash,data}[] }>

  async create(groupId, members, opts = {}) {
    if (this.#groups.has(groupId)) throw new Error("group already exists");
    this.#assertAllKeysValid(members);
    const state = {
      id: groupId,
      members: canonicalMembers(members),
      epoch: opts.epoch ?? 0n,
    };
    this.#groups.set(groupId, state);
    this.#inboxes.set(groupId, []);
    return { ...state, recipientKeys: this.#recipientKeys(state) };
  }

  async addMember(groupId, member) {
    const state = this.#group(groupId);
    this.#assertAllKeysValid([member]);
    const members = canonicalMembers([...state.members, member]);
    const next = { ...state, members, epoch: state.epoch + 1n };
    this.#groups.set(groupId, next);
    return { ...next, recipientKeys: this.#recipientKeys(next) };
  }

  async removeMember(groupId, member) {
    const state = this.#group(groupId);
    const members = state.members.filter(
      (m) => !(m.account === member.account && m.kindId === member.kindId),
    );
    if (members.length === state.members.length) throw new Error("not a member");
    const next = { ...state, members, epoch: state.epoch + 1n };
    this.#groups.set(groupId, next);
    return { ...next, recipientKeys: this.#recipientKeys(next) };
  }

  async send(groupId, plaintext) {
    const state = this.#group(groupId);
    // v1 authorship decision (mirrored by every transport; plan §3.2b): a
    // non-member cannot write. The in-memory transport has no caller identity,
    // so it accepts the group's own members as senders — the conformance test
    // drives the negative case through the pure decision function.
    const entries = state.members.map((m) => ({
      account: m.account,
      keyHash: memberKeyHash(m),
      data: plaintext,
    }));
    this.#inboxes.get(groupId).push({ epoch: state.epoch, entries });
    return `0x${Buffer.from(plaintext).toString("hex").padEnd(64, "0").slice(0, 64)}`;
  }

  async receive(groupId, member, _cursor) {
    this.#group(groupId);
    const batches = this.#inboxes.get(groupId);
    const out = [];
    for (const batch of batches) {
      for (const entry of batch.entries) {
        // Deliver whatever was sealed, including a zero-length plaintext: the
        // contract is "one batch, one delivery per addressed member", and
        // filtering empties here would make the reference disagree with the
        // on-chain transport for no reason.
        if (entry.account === member.account) out.push(entry.data);
      }
    }
    return out;
  }

  async describe(groupId) {
    const { members, epoch, id } = this.#group(groupId);
    return { id, members, epoch };
  }

  #group(id) {
    const g = this.#groups.get(id);
    if (!g) throw new Error(`unknown group ${id}`);
    return g;
  }

  #assertAllKeysValid(members) {
    const bad = members
      .map((m) => ({ m, v: validateMemberKey(m) }))
      .filter((x) => !x.v.ok);
    if (bad.length) {
      throw new Error(
        `invalid member key: ${bad.map((x) => `${x.m.account} (${x.v.reason})`).join(", ")}`,
      );
    }
  }

  #recipientKeys(state) {
    return state.members.map((m) => ({ account: m.account, keyHash: memberKeyHash(m) }));
  }
}

export { isAuthorizedSender };