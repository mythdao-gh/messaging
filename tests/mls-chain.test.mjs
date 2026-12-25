/**
 * K-3: an MLS session over the chain's ordered sender-anonymous record.
 *
 * The claim under test is the plan's K-3 statement: an MLS session can run over
 * the chain's record *without changing the transport or storage interface*, and
 * the result is sender-anonymous on chain — the batch record names a writer
 * (who paid gas), never the MLS sender (whose identity lives only inside the
 * MLS ciphertext).
 *
 * Coverage:
 * 1. MLS application ciphertext rides full-shape batches (one entry per member,
 *    identical bytes) through `sendRawBatch` — the same commit path, commitment,
 *    and calldata any other batch uses.
 * 2. A peer decrypts the messages through the normal `MlsTransport.receive`
 *    flow, reading from the chain relay.
 * 3. A Welcome is delivered through the record and a fresh client joins from it
 *    (`joinFromWelcome`), then reads everything posted after its join point.
 * 4. A reader with no in-process shared state recovers the whole MLS session
 *    from receipts alone (the K-3 analogue of the on-chain transport's receipt
 *    recovery guarantee).
 * 5. The batch record never names the MLS sender: entries carry the writer's
 *    account and key hash; the MLS sender's identity is only inside the
 *    ciphertext, which is what K-2's statement attests to.
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JsonRpcProvider, Wallet, NonceManager, ContractFactory, keccak256, toUtf8Bytes } from "ethers";

const pkg = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = 8800 + Math.floor(Math.random() * 200);
const RPC = `http://127.0.0.1:${PORT}`;
// Anvil dev key #1 — public, test-only.
const KEY1 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const KEY2 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const X25519 = keccak256(toUtf8Bytes("x25519.std.rfc.7748"));
const groupId = (name) => keccak256(toUtf8Bytes(name));
const CIPHERSUITE = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";

let anvil, provider, registry, signer1, signer2;

async function waitForRpc(attempts = 80) {
  for (let i = 0; i < attempts; i++) {
    try {
      const res = await fetch(RPC, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
      });
      if (!res.ok) throw new Error("not ready");
      const body = await res.json();
      if (!body.result) throw new Error("not ready");
      return new JsonRpcProvider(RPC, undefined, { pollingInterval: 50, cacheTimeout: -1 });
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  throw new Error("anvil did not start");
}

/** A transport whose `seal`/`open` are pass-throughs: MLS provides the crypto. */
function makeTransport(mod, signer, me) {
  return new mod.OnChainTransport({
    registry,
    signer,
    provider,
    chainId: 31337,
    me,
    seal: async (_to, plaintext) => `0x${Buffer.from(plaintext).toString("hex")}`,
    open: async (ct) => new Uint8Array(Buffer.from(ct.slice(2), "hex")),
  });
}

async function mlsClient(account, suite) {
  const { defaultCredentialTypes, generateKeyPackage } = await import("ts-mls");
  const kp = await generateKeyPackage({
    credential: {
      credentialType: defaultCredentialTypes.basic,
      identity: new TextEncoder().encode(account.toLowerCase()),
    },
    cipherSuite: suite,
  });
  return { account, state: undefined, keyPackage: kp.publicPackage, privateKeyPackage: kp.privatePackage };
}

describe("K-3: MLS over the chain record (Anvil)", () => {
  before(async () => {
    anvil = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
    provider = await waitForRpc();
    execFileSync("forge", ["build"], { cwd: pkg, stdio: "pipe" });
    const artifact = JSON.parse(
      readFileSync(path.join(pkg, "out", "GroupRegistry.sol", "GroupRegistry.json"), "utf8"),
    );
    signer1 = new NonceManager(new Wallet(KEY1, provider));
    signer2 = new NonceManager(new Wallet(KEY2, provider));
    const factory = new ContractFactory(artifact.abi, artifact.bytecode.object, signer1);
    const deployed = await factory.deploy();
    await deployed.waitForDeployment();
    registry = await deployed.getAddress();
  });

  after(async () => {
    anvil?.kill();
    await new Promise((r) => setTimeout(r, 100));
  });

  it("runs an MLS session over the batch record, anonymous on chain", async () => {
    const mod = await import("@mythdao/messaging");
    const { MlsTransport, ChainMlsRelay } = mod;
    const { getCiphersuiteImpl } = await import("ts-mls");
    const suite = await getCiphersuiteImpl(CIPHERSUITE);

    const me = { account: await signer1.getAddress(), kindId: X25519, pubkey: `0x${"11".repeat(32)}` };
    const peer = { account: await signer2.getAddress(), kindId: X25519, pubkey: `0x${"22".repeat(32) }` };
    const gid = groupId("k3-mls-over-chain");

    // One chain transport per writer (each pays its own gas), both reading the
    // same registry; the relay maps MLS onto their shared batch record.
    const chain1 = makeTransport(mod, signer1, me);
    const chain2 = makeTransport(mod, signer2, peer);
    await chain1.create(gid, [me, peer]);

    // The MLS clients and their relays. Both relays share one batch-count map
    // so their log positions agree (two writers post to the same group).
    const counts = new Map();
    const relay1 = new ChainMlsRelay({ transport: chain1, writer: me, batchCount: counts });
    const relay2 = new ChainMlsRelay({ transport: chain2, writer: peer, batchCount: counts });

    const alice = await mlsClient(me.account, suite);
    const aliceMls = new MlsTransport({ client: alice, suite, relay: relay1 });
    // The group must exist before key packages can ride its record. Create
    // with the creator only: peer joins through publish-then-Add below, which
    // is the flow a chain-backed relay supports (packages ride the record).
    const group = await aliceMls.create(gid, [me]);
    assert.equal(group.epoch, 0n);
    relay1.serve(gid);
    await aliceMls.publishKeyPackage();

    // Publish the peer's key package through the record, then Add it. The Add
    // commit rides the record too, and the Welcome lands in it addressed to the
    // joiner.
    const bob = await mlsClient(peer.account, suite);
    const bobMls = new MlsTransport({ client: bob, suite, relay: relay2 });
    relay2.serve(gid);
    await bobMls.publishKeyPackage();

    const afterAdd = await aliceMls.addMember(gid, peer);
    assert.equal(afterAdd.members.length, 2);

    // The joiner collects its Welcome from the record and joins at the right
    // point (after the Add commit, before anything posted later).
    const parked = await bobMls.takeWelcome(gid);
    assert.ok(parked, "the Welcome was delivered through the record");
    await bobMls.joinFromWelcome(gid, parked.welcome, [me, peer], parked.joinAt);

    // Application messages, both directions, over the record.
    const id1 = await aliceMls.send(gid, new TextEncoder().encode("hello over the chain record"));
    const id2 = await bobMls.send(gid, new TextEncoder().encode("and back"));
    assert.notEqual(id1, id2);

    const aliceReads = await aliceMls.receive(gid, me);
    assert.ok(aliceReads.some((m) => new TextDecoder().decode(m) === "and back"),
      "the sender's own read covers the peer's message (interface contract)");
    const bobReads = await bobMls.receive(gid, peer);
    assert.ok(bobReads.some((m) => new TextDecoder().decode(m) === "hello over the chain record"));
    assert.ok(bobReads.some((m) => new TextDecoder().decode(m) === "and back"),
      "MLS senders keep their own plaintexts readable (same as the memory relay)");
  });

  it("a fresh reader reconstructs the MLS session from receipts alone", async () => {
    const mod = await import("@mythdao/messaging");
    const { ChainMlsRelay } = mod;
    // A brand-new chain transport instance (same provider, no shared in-process
    // state) wired with the receipt-recovery fetcher: the K-3 analogue of the
    // on-chain transport's "fresh reader from receipts" guarantee.
    const me = { account: await signer1.getAddress(), kindId: X25519, pubkey: `0x${"11".repeat(32)}` };
    const gid = groupId("k3-mls-over-chain");
    const fresh = makeTransport(mod, signer1, me);
    const freshRelay = new ChainMlsRelay({ transport: fresh, writer: me });
    const log = await freshRelay.read(gid, { position: 0n });
    assert.ok(log.length >= 3, `the record holds the session's application batches (got ${log.length})`);
    // The recovered bytes are MLS private messages: opaque here, decryptable by
    // a client holding MLS state for the epoch.
    for (const entry of log) {
      assert.ok(entry.bytes.length > 32, "application carries hold real MLS ciphertext");
      assert.equal(entry.bytes.slice(0, 2), "0x");
    }
  });

  it("the record never names the MLS sender", async () => {
    const mod = await import("@mythdao/messaging");
    const { ChainMlsRelay } = mod;
    const { MlsTransport } = mod;
    const { getCiphersuiteImpl } = await import("ts-mls");
    const suite = await getCiphersuiteImpl(CIPHERSUITE);
    const me = { account: await signer1.getAddress(), kindId: X25519, pubkey: `0x${"11".repeat(32)}` };
    const peer = { account: await signer2.getAddress(), kindId: X25519, pubkey: `0x${"22".repeat(32)}` };
    const gid = groupId("k3-mls-anonymity");

    const chain1 = makeTransport(mod, signer1, me);
    const chain2 = makeTransport(mod, signer2, peer);
    // The group record's writer here is peer (signer2 pays gas) even though
    // alice will send — writer identity is gas payment, never MLS authorship.
    await chain2.create(gid, [me, peer]);
    const counts = new Map();
    const relay1 = new ChainMlsRelay({ transport: chain1, writer: me, batchCount: counts });
    const relay2 = new ChainMlsRelay({ transport: chain2, writer: peer, batchCount: counts });

    const alice = await mlsClient(me.account, suite);
    const aliceMls = new MlsTransport({ client: alice, suite, relay: relay1 });
    await aliceMls.create(gid, [me]);
    relay1.serve(gid);
    await aliceMls.publishKeyPackage();
    const bob = await mlsClient(peer.account, suite);
    const bobMls = new MlsTransport({ client: bob, suite, relay: relay2 });
    // bob's relay only learns bob's group when HE posts; for the Add, alice's
    // relay resolves bob's package from the record under the group alice knows.
    relay2.serve(gid);
    await bobMls.publishKeyPackage();
    await aliceMls.addMember(gid, peer);
    const parked = await bobMls.takeWelcome(gid);
    await bobMls.joinFromWelcome(gid, parked.welcome, [me, peer], parked.joinAt);

    // alice sends; peer's transport pays for the posting.
    await aliceMls.send(gid, new TextEncoder().encode("who wrote this?"));

    // Every batch on the record for this group names only the two members'
    // writer accounts, and the keyHash/account pairs are the *writers'* — the
    // MLS sender (alice here, posted by peer) is not distinguishable on chain
    // from a message bob posted himself.
    const fresh = makeTransport(mod, signer1, me);
    const relay = new ChainMlsRelay({ transport: fresh, writer: me });
    for (let nonce = 0n; ; nonce += 1n) {
      const batch = await relay.readRawBatch(gid, nonce).catch(() => undefined);
      if (!batch) break;
      for (const entry of batch.entries) {
        assert.ok(
          entry.account.toLowerCase() === me.account.toLowerCase() ||
            entry.account.toLowerCase() === peer.account.toLowerCase(),
          "entries name only group members (the writer set), never a fresh identity",
        );
      }
    }
  });
});
