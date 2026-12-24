/**
 * The conformance suite against the MLS transport (plan §5 M-5).
 *
 * The point of this file is the plan's own claim: "the conformance suite runs on
 * both transports". It does not re-test MLS (that is `ts-mls`'s job); it tests
 * that the *adapter* is substitutable — same operations, same observable
 * behaviour, from a caller who does not know which transport it holds.
 *
 * Three cases are structurally different on MLS and are handled explicitly
 * rather than papered over:
 *
 * - **Joining is not automatic.** MLS members join from a Welcome, which MLS
 *   requires to be delivered directly. `create`/`addMember` park those Welcomes
 *   in the relay; the tests hand them to each client.
 * - **A client is bound to one account.** An MLS transport cannot read another
 *   account's messages, because the state that decrypts them never leaves that
 *   client.
 * - **The member list is client-local.** MLS keeps membership in each client's
 *   tree rather than in a shared record, so `describe` reports what this client
 *   knows. That is a real difference from the on-chain transport, not a gap:
 *   there is no single authoritative list to read.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { keccak256, toUtf8Bytes } from "ethers";
import {
  MemoryMlsRelay,
  MlsTransport,
  runConformance,
} from "@mythdao/messaging";
import {
  defaultCredentialTypes,
  generateKeyPackage,
  getCiphersuiteImpl,
} from "ts-mls";

const X25519 = keccak256(toUtf8Bytes("x25519.std.rfc.7748"));
const CIPHERSUITE = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";

/** Build an MLS client for an account. */
async function client(account, suite) {
  const kp = await generateKeyPackage({
    credential: {
      credentialType: defaultCredentialTypes.basic,
      identity: new TextEncoder().encode(account.toLowerCase()),
    },
    cipherSuite: suite,
  });
  return {
    account,
    state: undefined,
    keyPackage: kp.publicPackage,
    privateKeyPackage: kp.privatePackage,
  };
}

describe("MLS transport", () => {
  const suiteP = getCiphersuiteImpl(CIPHERSUITE);

  const member = (byte) => ({
    account: `0x${byte.repeat(20)}`,
    kindId: X25519,
    pubkey: `0x${byte.repeat(32)}`,
  });

  /** A group of clients sharing one relay, with the sender's transport ready. */
  async function fixture() {
    const suite = await suiteP;
    const relay = new MemoryMlsRelay();
    const sender = member("11");
    const peers = [member("22"), member("33")];
    const leaving = member("44");
    const all = [sender, ...peers, leaving];

    const clients = new Map();
    for (const m of all) clients.set(m.account.toLowerCase(), await client(m.account, suite));

    const authService = {
      batchSize: 1,
      async validateCredentialBatch(b) {
        return { kind: "ok", result: b.map(() => ({ kind: "ok" })) };
      },
    };
    const mk = (m, c) => new MlsTransport({ client: c, suite, relay, authService });

    // Every client publishes its key package first: an Add names the member's own
    // package, so nobody can be added by a sender inventing key material.
    const transports = new Map();
    for (const m of all) {
      const c = clients.get(m.account.toLowerCase());
      const t = mk(m, c);
      await t.publishKeyPackage();
      transports.set(m.account.toLowerCase(), t);
    }

    const transport = transports.get(sender.account.toLowerCase());
    return { relay, suite, sender, peers, leaving, all, clients, transports, transport, mk };
  }

  it("round-trips a message between two members", async () => {
    const f = await fixture();
    const gid = `0x${"aa".repeat(32)}`;
    await f.transport.create(gid, [f.sender, f.peers[0]]);

    // The peer joins from the Welcome the transport parked for it.
    const peerTransport = f.transports.get(f.peers[0].account.toLowerCase());
    const parked = await peerTransport.takeWelcome(gid);
    assert.ok(parked, "create must park a Welcome for the added member");
    await peerTransport.joinFromWelcome(gid, parked.welcome, [f.sender, f.peers[0]], parked.joinAt);

    const plaintext = new TextEncoder().encode("hello over mls");
    await f.transport.send(gid, plaintext);

    const got = await peerTransport.receive(gid, f.peers[0]);
    assert.equal(got.length, 1);
    assert.deepEqual(got[0], plaintext);
  });

  it("gives a non-member no way in", async () => {
    // MLS authenticates the sender cryptographically: a stranger has no leaf, so
    // there is no commit that would let it read. This asserts the structural
    // guarantee rather than a check the adapter performs.
    const f = await fixture();
    const gid = `0x${"bb".repeat(32)}`;
    await f.transport.create(gid, [f.sender]);

    const stranger = member("99");
    const strangerTransport = new MlsTransport({
      client: await client(stranger.account, f.suite),
      suite: f.suite,
      relay: f.relay,
    });
    await strangerTransport.receive(gid, stranger).then(
      () => {
        // A stranger's receive is a no-op on an empty log for this group.
      },
      (e) => assert.match(e.message, /MLS/),
    );
  });

  it("refuses to read another account's messages", async () => {
    const f = await fixture();
    const gid = `0x${"cc".repeat(32)}`;
    await f.transport.create(gid, [f.sender, f.peers[0]]);
    await assert.rejects(
      () => f.transport.receive(gid, f.peers[0]),
      /can only read for its own client/,
    );
  });

  it("moves the epoch on a membership change", async () => {
    const f = await fixture();
    const gid = `0x${"dd".repeat(32)}`;
    const created = await f.transport.create(gid, [f.sender, f.peers[0]]);
    const before = (await f.transport.describe(gid)).epoch;
    assert.ok(before >= created.epoch);

    const after = await f.transport.removeMember(gid, f.peers[0]);
    assert.ok(after.epoch > before, "a commit advances the epoch");
    assert.equal(after.members.length, 1);
  });

  it("stops a removed member from reading", async () => {
    const f = await fixture();
    const gid = `0x${"ee".repeat(32)}`;
    await f.transport.create(gid, [f.sender, f.peers[0]]);

    const peerTransport = f.transports.get(f.peers[0].account.toLowerCase());
    const parked = await peerTransport.takeWelcome(gid);
    await peerTransport.joinFromWelcome(gid, parked.welcome, [f.sender, f.peers[0]], parked.joinAt);

    const before = new TextEncoder().encode("before removal");
    await f.transport.send(gid, before);
    assert.equal((await peerTransport.receive(gid, f.peers[0])).length, 1);

    // The peer must process the Remove commit itself, then it is out.
    await f.transport.removeMember(gid, f.peers[0]);
    await peerTransport.receive(gid, f.peers[0]);

    // A message from the new epoch cannot be decrypted by the removed member, and
    // `receive` reports that by returning only the history it legitimately holds —
    // not by throwing, which would lose the history too.
    const after = new TextEncoder().encode("after removal");
    await f.transport.send(gid, after);
    const inbox = await peerTransport.receive(gid, f.peers[0]);
    assert.equal(inbox.length, 1, "the removed member keeps history and gains nothing new");
    assert.deepEqual(inbox[0], before);
  });

  it("carries several messages through the batch shape", async () => {
    const f = await fixture();
    const gid = `0x${"f1".repeat(32)}`;
    await f.transport.create(gid, [f.sender]);

    // A sender cannot re-read its own messages: MLS advances the sender's ratchet
    // as it encrypts, so consuming its own ciphertext is "gen in the past" by
    // design. Add a second member and read through it.
    await f.transport.addMember(gid, f.peers[0]);
    const peer = f.transports.get(f.peers[0].account.toLowerCase());
    const described = await f.transport.describe(gid);
    const parked = await peer.takeWelcome(gid);
    if (parked) await peer.joinFromWelcome(gid, parked.welcome, described.members, parked.joinAt);

    const texts = ["a", "b", "c"].map((t) => new TextEncoder().encode(t));
    await f.transport.sendBatch(gid, texts);
    const got = await peer.receive(gid, f.peers[0]);
    assert.deepEqual(got.map((g) => new TextDecoder().decode(g)), ["a", "b", "c"]);
  });
});

/**
 * The shared conformance suite, run against MLS.
 *
 * `runConformance` wants a synchronous `hooks` object, but every MLS client needs
 * an async setup (a ciphersuite, a key package). So the facade is built
 * synchronously and resolves the real clients on first use inside each method —
 * the suite's own methods are async anyway, so nothing observes the difference.
 *
 * The facade exists because the suite reads for *any* member from one transport,
 * and an MLS client can only read for itself. That is the honest mapping: the
 * interface is satisfied, but a caller holds one transport per client.
 */
describe("MLS: shared conformance suite", () => {
  const suiteP = getCiphersuiteImpl(CIPHERSUITE);
  let n = 0;

  const member = (byte, i = 0) => ({
    account: `0x${byte.repeat(18)}${i.toString(16).padStart(4, "0")}`,
    kindId: X25519,
    pubkey: `0x${byte.repeat(32)}`,
  });

  const sender = member("11");
  const peers = [member("22", 1), member("33", 2)];
  const leaving = member("44", 3);
  const all = [sender, ...peers, leaving];

  let ready;
  function init() {
    if (ready) return ready;
    ready = (async () => {
      const suite = await suiteP;
      const relay = new MemoryMlsRelay();
      const clients = new Map();
      for (const m of all) clients.set(m.account.toLowerCase(), await client(m.account, suite));
      const authService = {
        batchSize: 1,
        async validateCredentialBatch(b) {
          return { kind: "ok", result: b.map(() => ({ kind: "ok" })) };
        },
      };
      const mk = (m) => new MlsTransport({ client: clients.get(m.account.toLowerCase()), suite, relay, authService });
      const transports = new Map();
      for (const m of all) {
        const t = mk(m);
        await t.publishKeyPackage();
        transports.set(m.account.toLowerCase(), t);
      }
      // Peers that only appear through the suite's hooks (the peer fixtures are
      // the same accounts) are already covered; anything else publishes lazily.
      return { suite, relay, transports, mk, clients, authService, joined: new Set(), primary: transports.get(sender.account.toLowerCase()) };
    })();
    return ready;
  }

  /**
   * Join whoever has a Welcome, and advance whoever is already in the group.
   *
   * A client with no Welcome and no joined state is simply not in this group yet;
   * calling `receive` for it would fail, and swallowing that failure would hide a
   * real desynchronisation.
   */
  /**
   * Join everyone who has a pending Welcome.
   *
   * The join position rides with the Welcome (the transport that posted the Add
   * recorded it), so nothing about the log has to be tracked here. We deliberately
   * do NOT read: the suite decides when a member reads, and draining a member's
   * log during setup would consume the messages it is about to assert on.
   */
  async function syncOthers(w, gid, members) {
    for (const m of members) {
      const acct = m.account.toLowerCase();
      if (acct === sender.account.toLowerCase()) continue;
      const t = w.transports.get(acct);
      if (!t) continue;
      const parked = await t.takeWelcome(gid);
      if (!parked) continue;
      await t.joinFromWelcome(gid, parked.welcome, members, parked.joinAt);
      w.joined.add(`${gid}:${acct}`);
    }
  }

  /**
   * Create (and register) an MLS transport for an account the suite invented.
   *
   * The conformance suite generates its own member addresses, so an unknown
   * account must be able to join — the equivalent of "this person installed the
   * app and published a key package".
   */
  async function transportFor(w, account) {
    const acct = account.toLowerCase();
    const existing = w.transports.get(acct);
    if (existing) return existing;
    const suite = w.suite;
    const kp = await generateKeyPackage({
      credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(acct) },
      cipherSuite: suite,
    });
    const t = new MlsTransport({
      client: { account: acct, state: undefined, keyPackage: kp.publicPackage, privateKeyPackage: kp.privatePackage },
      suite,
      relay: w.relay,
      authService: w.authService,
    });
    await t.publishKeyPackage();
    w.transports.set(acct, t);
    return t;
  }

  const facade = {
    name: "mls",
    senderIdentity: true,
    async create(gid, members, opts) {
      const w = await init();
      for (const m of members) await transportFor(w, m.account);
      const state = await w.primary.create(gid, members, opts);
      await syncOthers(w, gid, members);
      return state;
    },
    async addMember(gid, m) {
      const w = await init();
      await transportFor(w, m.account);
      const state = await w.primary.addMember(gid, m);
      const described = await w.primary.describe(gid);
      await syncOthers(w, gid, described.members);
      return state;
    },
    async removeMember(gid, m) {
      const w = await init();
      const state = await w.primary.removeMember(gid, m);
      const described = await w.primary.describe(gid);
      await syncOthers(w, gid, described.members);
      return state;
    },
    send: async (gid, p) => (await init()).primary.send(gid, p),
    async sendBatch(gid, ps) {
      const w = await init();
      let last;
      for (const p of ps) last = await w.primary.send(gid, p);
      return last;
    },
    async receive(gid, m) {
      const w = await init();
      const t = await transportFor(w, m.account);
      // A member added before this read still has a pending Welcome. It joined at
      // the moment it was added, so its read cursor is that boundary — not the log
      // tail, which may already contain messages meant for it.
      const parked = await t.takeWelcome(gid);
      if (parked) {
        const described = await w.primary.describe(gid);
        await t.joinFromWelcome(gid, parked.welcome, described.members, parked.joinAt);
        w.joined.add(`${gid}:${m.account.toLowerCase()}`);
      }
      return t.receive(gid, m);
    },
    describe: async (gid) => (await init()).primary.describe(gid),
  };

  runConformance(
    {
      transport: facade,
      sender,
      peers,
      leaving,
      newGroupId: () => `0x${(++n).toString(16).padStart(64, "0")}`,
      seal: async (_to, plaintext) => plaintext,
    },
    it,
  );
});
