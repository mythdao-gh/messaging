/**
 * The shared conformance suite (plan §4).
 *
 * Vectors, not implementation: every transport must pass the same checks, so a
 * tool written once works against either. The suite is deliberately written
 * against `MessagingTransport` only — it never reaches for a transport-specific
 * affordance, because doing so would let a transport special-case the tests.
 */
import assert from "node:assert/strict";
import { keccak256, toUtf8Bytes } from "ethers";
import type { Member, MessagingTransport } from "./types.js";
import type { KeyRegistryReader, RegistryKeyView } from "./recipients.js";
import { isAuthorizedSender, validateMemberKey } from "./keys.js";

export interface ConformanceHooks {
  transport: MessagingTransport;
  sender: Member;
  peers: Member[];
  /** A member that will be removed; must start as a member. */
  leaving: Member;
  /** Make a fresh, empty group id for each test. */
  newGroupId(): `0x${string}`;
  /** Encrypt for a member (transport-agnostic: the test supplies a cipher). */
  seal(to: Member, plaintext: Uint8Array): Promise<Uint8Array>;
  /** Decrypt for a member. */
  open(from: Member, sealed: Uint8Array): Promise<Uint8Array>;
}

type Test = (name: string, fn: () => Promise<void>) => void;

/**
 * `keccak256("x25519.std.rfc.7748")` — the known kind the conformance fixture
 * uses. Fixed here so the suite can construct a malformed key of a *known* kind
 * independently of whatever kind a transport's fixture members happen to use.
 */
function x25519KindId(): `0x${string}` {
  return keccak256(toUtf8Bytes("x25519.std.rfc.7748")) as `0x${string}`;
}

/**
 * Run the suite against a transport.
 *
 * `it` is injected rather than imported so the same file works under
 * `node:test`, vitest, or a custom runner.
 */
export function runConformance(hooks: ConformanceHooks, it: Test): void {
  // Read the hooks lazily at call time, never captured at registration: a
  // transport whose chain objects are created asynchronously must still be
  // usable, and a captured reference would freeze whatever existed at
  // `describe`-time.
  const transport = () => hooks.transport;
  const all = () => [hooks.sender, ...hooks.peers, hooks.leaving];
  /** Everyone except the author — see the note in "round-trips a message". */
  const recipients = () => [...hooks.peers, hooks.leaving];

  it("creates a group whose descriptor is stable and complete", async () => {
    const id = hooks.newGroupId();
    const state = await transport().create(id, all());
    assert.equal(state.id, id);
    assert.equal(state.members.length, all().length);
    // The epoch is deliberately *not* asserted to be zero. An epoch is a
    // transport's own monotonic counter, and MLS must run one commit per added
    // member, so a freshly created MLS group is already past zero. What the
    // interface promises is that epochs only move forward on a membership change
    // (asserted below), not that they start anywhere in particular.
    assert.equal(typeof state.epoch, "bigint", "epoch is a bigint on every transport");

    const described = await transport().describe(id);
    assert.equal(described.id, id);
    assert.equal(described.members.length, all().length);
    // Membership is order-insensitive: same set, any order.
    const norm = (ms: Member[]) => ms.map((m) => `${m.account}:${m.kindId}`).sort();
    assert.deepEqual(norm(described.members), norm(all()));
  });

  it("round-trips a message to every member", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, all());
    const plaintext = new TextEncoder().encode("hello, group");
    await transport().send(id, plaintext);

    // Everyone but the author: MLS advances the *sender's* ratchet as it
    // encrypts, so a sender re-processing its own ciphertext is "gen in the
    // past" by design. Reading one's own message back is not something either
    // transport promises, so the suite does not require it.
    for (const member of recipients()) {
      const received = await transport().receive(id, member);
      assert.equal(received.length, 1, `member ${member.account} should read the message`);
      assert.deepEqual(received[0], plaintext);
    }
  });

  it("round-trips a multi-message batch in send order", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, all());
    const t = transport();
    // Skip transports that provide no batching shape; a loop over `send` is a
    // conformant (if less efficient) implementation.
    if (typeof t.sendBatch !== "function") return;

    const sent = ["first", "second", "third"].map((s) => new TextEncoder().encode(s));
    await t.sendBatch(id, sent);

    for (const member of recipients()) {
      const received = await t.receive(id, member);
      assert.equal(received.length, sent.length, `member ${member.account} should read every message`);
      // Order is part of the contract: a reader must see the sends in the order
      // the author made them, not the order entries happen to be sorted in.
      assert.deepEqual(
        received.map((r) => new TextDecoder().decode(r)),
        sent.map((s) => new TextDecoder().decode(s)),
      );
    }
  });

  it("a multi-message batch reaches every member exactly once per message", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, all());
    const t = transport();
    if (typeof t.sendBatch !== "function") return;

    // Two sends of the *same* plaintext must stay two distinct messages: entry
    // count per member is the thing that would silently collapse if the batch
    // were flattened by recipient.
    const same = new TextEncoder().encode("same");
    await t.sendBatch(id, [same, same]);
    const got = await t.receive(id, hooks.peers[0]!);
    assert.equal(got.length, 2, "two sends stay two messages");
  });

  it("round-trips a zero-length plaintext without inventing messages", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, [hooks.sender]);
    // A zero-length message is still a batch addressed to the members, so it is
    // *delivered* (as an empty plaintext) rather than silently dropped. What it
    // must not do is deliver more than one message or corrupt the plaintext.
    await transport().send(id, new Uint8Array());
    const got = await transport().receive(id, hooks.sender);
    assert.equal(got.length, 1, "exactly one delivery, not a phantom or a drop");
    assert.equal(got[0].length, 0, "the plaintext is preserved exactly");
  });

  it("stops delivering to a removed member but keeps their history", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, all());

    const before = new TextEncoder().encode("before removal");
    await transport().send(id, before);
    assert.equal((await transport().receive(id, hooks.leaving)).length, 1);

    const epochBefore = (await transport().describe(id)).epoch;
    const state = await transport().removeMember(id, hooks.leaving);
    assert.ok(state.epoch > epochBefore, "a membership change bumps the epoch");

    const after = new TextEncoder().encode("after removal");
    await transport().send(id, after);
    // The removed member does not receive the new message...
    const leavingInbox = await transport().receive(id, hooks.leaving);
    assert.equal(leavingInbox.length, 1, "history stays readable");
    // ...while remaining members do.
    const peerInbox = await transport().receive(id, hooks.peers[0]!);
    assert.equal(peerInbox.length, 2);
  });

  it("describes the member set and epoch consistently after a change", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, all());
    // Same kind as the fixture's members, so the length rule matches the key.
    const added: Member = {
      account: `0x${"ab".repeat(20)}` as `0x${string}`,
      kindId: x25519KindId(),
      pubkey: `0x${"cd".repeat(32)}` as `0x${string}`,
    };
    // A membership change moves the epoch forward; the absolute number is the
    // transport's own counter (MLS runs one commit per member, so it does not
    // start at zero or advance by exactly one per operation).
    const epochBefore = (await transport().describe(id)).epoch;
    const state = await transport().addMember(id, added);
    assert.equal(state.members.length, all().length + 1);
    assert.ok(state.epoch > epochBefore, "adding a member advances the epoch");
    const described = await transport().describe(id);
    assert.equal(described.epoch, state.epoch, "describe agrees with the returned state");
    // Case-insensitive: the chain returns checksummed addresses.
    assert.ok(
      described.members.some((m) => m.account.toLowerCase() === added.account.toLowerCase()),
    );
  });

  it("rejects a sender who is not a member (the v1 authorship decision)", async () => {
    const id = hooks.newGroupId();
    await transport().create(id, [hooks.sender]);
    // The decision is pure and is what every transport uses:
    assert.equal(isAuthorizedSender([hooks.sender], hooks.sender), true);
    assert.equal(isAuthorizedSender([hooks.sender], hooks.peers[0]!), false);
    // A transport that carries caller identity enforces it; one that does not
    // (such as the in-memory reference) has nothing to enforce, and the
    // decision function above is then the only check. Either way the *decision*
    // is the same, which is the invariant that matters and the one K-2 replaces.
    const t = transport();
    if (t.senderIdentity && t.sendAs) {
      const sendAs = t.sendAs.bind(t);
      await assert.rejects(
        () => sendAs(hooks.peers[0]!, id, new Uint8Array()) as Promise<unknown>,
        /not a member|unauthorized/i,
      );
    }
  });

  it("fails a batch containing a malformed key for a known kind", async () => {
    const id = hooks.newGroupId();
    const broken: Member = {
      account: `0x${"ef".repeat(20)}` as `0x${string}`,
      // A *known* kind, so the length rule applies — but far too few bytes.
      kindId: x25519KindId(),
      pubkey: `0x${"11".repeat(4)}` as `0x${string}`,
    };
    const verdict = validateMemberKey(broken);
    assert.equal(verdict.ok, false, "the pure decision must fail closed");

    // And a transport must refuse to create a group around it, rather than
    // silently narrowing the batch (plan §3.2a: a narrowed batch is a bug).
    await assert.rejects(
      () => transport().create(id, [hooks.sender, broken]) as Promise<unknown>,
      /key|invalid|malformed/i,
    );
  });

  it("accepts an unknown key kind (the registry is permissionless)", async () => {
    const id = hooks.newGroupId();
    const experimental: Member = {
      account: `0x${"12".repeat(20)}` as `0x${string}`,
      kindId: `0x${"34".repeat(32)}` as `0x${string}`, // no length rule anywhere
      pubkey: `0x${"56".repeat(7)}` as `0x${string}`,
    };
    const verdict = validateMemberKey(experimental);
    assert.equal(verdict.ok, true, "a kind with no known rule must not be refused");
    const state = await transport().create(id, [hooks.sender, experimental]);
    assert.equal(state.members.length, 2);
  });

  it("fails a batch whose recipient key was revoked or superseded", async () => {
    const id = hooks.newGroupId();
    const t = transport();
    // Only meaningful for a transport that re-reads keys from a registry at send
    // time. MLS authenticates a leaf's signature key rather than the registry's
    // encryption key, so there is nothing to revoke here.
    if (typeof (t as { swapKeysForTesting?: unknown }).swapKeysForTesting !== "function") return;
    const swap = (next?: KeyRegistryReader) =>
      (t as unknown as { swapKeysForTesting(n?: KeyRegistryReader): KeyRegistryReader | undefined }).swapKeysForTesting(next);
    await t.create(id, all());

    // The registry's only revocation signal is supersession, so the sender must
    // re-read the key on send rather than trusting what the member set captured
    // (plan §0, §3.2a).
    const revokedPeer = hooks.peers[0]!;
    const stub = {
      async recipientKeys(account: `0x${string}`) {
        if (account.toLowerCase() === revokedPeer.account.toLowerCase()) {
          return [{ keyHash: `0x${"00".repeat(32)}`, account, kindId: revokedPeer.kindId, pubkey: revokedPeer.pubkey, revoked: true }] as RegistryKeyView[];
        }
        return [];
      },
    };
    const before = swap(stub);
    try {
      await assert.rejects(
        () => t.send(id, new TextEncoder().encode("must not arrive")) as Promise<unknown>,
        /no active key|revoked/i,
      );
    } finally {
      swap(before);
    }
  });

  it("refuses a repeated create of the same group", async () => {
    const id = hooks.newGroupId();
    const first = await transport().create(id, all());
    // Await the rejection rather than using assert.throws: a transport is async,
    // and an unawaited rejection would surface as an unhandled rejection.
    // `create` may reject with the contract's error name or a transport message.
    // The contract's error name is `GroupExists`; a transport may also phrase
    // it in prose, so accept either.
    await assert.rejects(() => transport().create(id, all(), {}), /already exist|GroupExists/i);
    assert.equal((await transport().describe(id)).epoch, first.epoch, "the original group is untouched");
  });
}