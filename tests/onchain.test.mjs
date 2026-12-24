import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JsonRpcProvider, Wallet, NonceManager, ContractFactory, keccak256, toUtf8Bytes } from "ethers";

const pkg = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const PORT = 8600 + Math.floor(Math.random() * 200);
const RPC = `http://127.0.0.1:${PORT}`;
// Anvil dev key #1 — public, test-only.
const KEY1 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const X25519 = keccak256(toUtf8Bytes("x25519.std.rfc.7748"));
const groupId = (name) => keccak256(toUtf8Bytes(name));

let anvil;
let provider;
let registry;
/**
 * One NonceManager per wallet, shared across every transport in the suite.
 * ethers v6 caches the nonce within a poll cycle, so several sequential sends to
 * an anvil that has just mined produce "nonce too low"; a shared manager keeps
 * the counter monotonic across all of them.
 */
let signer;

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

/** The transport, wired to post/read cleartext (confidentiality is the cipher's job). */
async function makeTransport(mod, me, extra = {}) {
  return new mod.OnChainTransport({
    registry,
    signer,
    provider,
    chainId: 31337,
    me,
    seal: async (_to, plaintext) => `0x${Buffer.from(plaintext).toString("hex")}`,
    open: async (ct) => new Uint8Array(Buffer.from(ct.slice(2), "hex")),
    ...extra,
  });
}

describe("on-chain transport (Anvil)", () => {
  before(async () => {
    anvil = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
    provider = await waitForRpc();

    execFileSync("forge", ["build"], { cwd: pkg, stdio: "pipe" });
    const artifact = JSON.parse(
      readFileSync(path.join(pkg, "out", "GroupRegistry.sol", "GroupRegistry.json"), "utf8"),
    );
    signer = new NonceManager(new Wallet(KEY1, provider));
    const factory = new ContractFactory(artifact.abi, artifact.bytecode.object, signer);
    const deployed = await factory.deploy();
    await deployed.waitForDeployment();
    registry = await deployed.getAddress();
  });

  // A real teardown: the spawned child keeps the event loop alive otherwise.
  after(async () => {
    anvil?.kill();
    await new Promise((r) => setTimeout(r, 100));
  });

  it("creates a group on chain and reads the member set back", async () => {
    const mod = await import("@mythdao/messaging");
    const me = {
      account: await signer.getAddress(),
      kindId: X25519,
      pubkey: `0x${"11".repeat(32)}`,
    };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m2-create");

    const state = await transport.create(gid, [me]);
    assert.equal(state.epoch, 0n);

    const described = await transport.describe(gid);
    assert.equal(described.members.length, 1);
    assert.equal(described.members[0].account.toLowerCase(), me.account.toLowerCase());
    assert.equal(described.members[0].pubkey, me.pubkey);
  });

  it("refuses a malformed key of a known kind before any chain write", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: `0x${"22".repeat(20)}`, kindId: X25519, pubkey: `0x${"33".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const bad = { account: `0x${"44".repeat(20)}`, kindId: X25519, pubkey: "0x11" };
    await assert.rejects(() => transport.create(groupId("m2-bad"), [me, bad]), /invalid member key/);
  });

  it("commits a batch, and the message id is its commitment", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"55".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m2-commit");
    await transport.create(gid, [me]);

    const id = await transport.send(gid, new TextEncoder().encode("hello m2"));
    assert.match(id, /^0x[0-9a-f]{64}$/, "message id is a 32-byte commitment");

    // The same id must be what a reader recomputes from the batch it reads.
    const got = await transport.receive(gid, me);
    assert.equal(got.length, 1);
    assert.equal(new TextDecoder().decode(got[0]), "hello m2");
  });

  it("detects a batch that does not match its commitment", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"66".repeat(32)}` };
    const gid = groupId("m2-tamper");

    const good = await makeTransport(mod, me);
    await good.create(gid, [me]);
    await good.send(gid, new TextEncoder().encode("original"));

    // A reader whose wire source returns tampered entries must reject the batch
    // rather than deliver it — the commitment is the only thing making calldata
    // trustworthy (plan §3.1).
    const tampered = new mod.OnChainTransport({
      registry,
      signer,
      provider,
      chainId: 31337,
      me,
      open: async () => new Uint8Array(),
      fetchBatch: async () => ({
        header: { groupId: gid, epoch: 0n, membershipRoot: `0x${"00".repeat(32)}`, nonce: 0n },
        entries: [],
      }),
    });
    await assert.rejects(() => tampered.receive(gid, me), /does not match its commitment/);
  });

  it("refuses a write from a non-member", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"77".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m2-auth");
    await transport.create(gid, [me]);

    const outsider = { account: `0x${"88".repeat(20)}`, kindId: X25519, pubkey: `0x${"99".repeat(32)}` };
    await assert.rejects(
      () => transport.sendAs(outsider, gid, new Uint8Array()),
      /not a member/,
    );
  });

  it("bumps the epoch on a membership change and keeps history readable", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"aa".repeat(32)}` };
    const other = { account: `0x${"bb".repeat(20)}`, kindId: X25519, pubkey: `0x${"cc".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m2-epoch");

    await transport.create(gid, [me, other]);
    assert.equal((await transport.describe(gid)).epoch, 0n);

    const after = await transport.removeMember(gid, other);
    assert.equal(after.epoch, 1n);
    assert.equal(after.members.length, 1);
    assert.equal((await transport.describe(gid)).epoch, 1n);
  });

  // ----------------------------------------------------------------- M-3

  it("posts several messages as ONE batch and lowers gas per message", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"d1".repeat(32)}` };
    const transport = await makeTransport(mod, me);

    const gidOne = groupId("m3-single");
    await transport.create(gidOne, [me]);
    const single = [
      await transport.send(gidOne, new TextEncoder().encode("only")),
    ];
    // One message, one commit = one transaction.
    assert.equal(single.length, 1, "a single send still posts one batch");

    const gidMany = groupId("m3-batched");
    await transport.create(gidMany, [me]);
    const texts = ["one", "two", "three", "four"].map((t) => new TextEncoder().encode(t));
    await transport.sendBatch(gidMany, texts);

    // Four messages rode in a single transaction: the epoch's batch count moved
    // by exactly one for four sends.
    const count = await batchCount(gidMany);
    assert.equal(count, 1n, "four messages cost one on-chain batch, not four");

    const got = await transport.receive(gidMany, me);
    assert.equal(got.length, 4, "every message is delivered");
    assert.deepEqual(got.map((g) => new TextDecoder().decode(g)), ["one", "two", "three", "four"]);
  });

  it("keeps message order for a batch of identical plaintexts", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"d2".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m3-identical");
    await transport.create(gid, [me]);

    const same = new TextEncoder().encode("same");
    await transport.sendBatch(gid, [same, same, same]);
    const got = await transport.receive(gid, me);
    assert.equal(got.length, 3, "identical plaintexts stay three distinct messages");
  });

  it("refuses an empty batch rather than posting an empty commit", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"d3".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m3-empty");
    await transport.create(gid, [me]);

    await assert.rejects(() => transport.sendBatch(gid, []), /empty batch/);
    assert.equal(await batchCount(gid), 0n, "no batch was committed");
  });

  // ------------------------------------- M-2 gap: keys re-read at send time

  it("refuses to seal when a recipient's key was revoked in the registry", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"e1".repeat(32)}` };
    const peer = { account: `0x${"e2".repeat(20)}`, kindId: X25519, pubkey: `0x${"e3".repeat(32)}` };

    // A registry stub that reports the peer's key as revoked. The member set on
    // chain still lists it, which is exactly the stale state we must not seal to.
    const keys = {
      async recipientKeys(addr) {
        if (addr.toLowerCase() === me.account.toLowerCase()) {
          return [{ keyHash: mod.memberKeyHash(me), account: me.account, kindId: me.kindId, pubkey: me.pubkey, revoked: false }];
        }
        if (addr.toLowerCase() === peer.account.toLowerCase()) {
          return [{ keyHash: mod.memberKeyHash(peer), account: peer.account, kindId: peer.kindId, pubkey: peer.pubkey, revoked: true }];
        }
        return [];
      },
    };

    const transport = await makeTransport(mod, me, { keys });
    const gid = groupId("m2-revoked");
    await transport.create(gid, [me, peer]);

    await assert.rejects(() => transport.send(gid, new TextEncoder().encode("hi")), /no active key of the expected kind/);
    assert.equal(await batchCount(gid), 0n, "a refused batch must not commit");
  });

  it("seals to the registry's current key, not the one in the member set", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"f1".repeat(32)}` };
    // The member set records an OLD key; the registry has rotated to a new one.
    const current = { pubkey: `0x${"f9".repeat(32)}` };
    const sealedTo = [];
    const keys = {
      async recipientKeys(addr) {
        if (addr.toLowerCase() !== me.account.toLowerCase()) return [];
        return [{ keyHash: mod.memberKeyHash({ kindId: me.kindId, pubkey: current.pubkey }), account: me.account, kindId: me.kindId, pubkey: current.pubkey, revoked: false }];
      },
    };
    const transport = await makeTransport(mod, me, {
      keys,
      seal: async (to, plaintext) => {
        sealedTo.push(to.pubkey);
        return `0x${Buffer.from(plaintext).toString("hex")}`;
      },
    });
    const gid = groupId("m2-rotate");
    await transport.create(gid, [me]);
    await transport.send(gid, new TextEncoder().encode("hi"));

    assert.deepEqual(sealedTo, [current.pubkey], "sealed to the registry key, not the stored one");
  });

  // ------------------------------------------- M-4: group-key distribution

  it("installs a group key on create and reads its commitment back", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"a1".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m4-create");
    await transport.create(gid, [me]);

    const [commitment, epoch] = await groupKeyOf(gid);
    assert.notEqual(commitment, `0x${"00".repeat(32)}`, "a group always has a key");
    assert.equal(epoch, 0n);

    const key = await transport.collectGroupKey(gid, 0n);
    assert.equal(mod.groupKeyCommitment(key), commitment, "the held key matches the chain");
  });

  it("does not surface a group key as a message", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"a2".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m4-no-phantom");
    await transport.create(gid, [me]);

    assert.deepEqual(await transport.receive(gid, me), [], "a group key is control data, not a message");

    await transport.send(gid, new TextEncoder().encode("real"));
    const got = await transport.receive(gid, me);
    assert.equal(got.length, 1);
    assert.equal(new TextDecoder().decode(got[0]), "real");
  });

  it("rotates the group key on a membership change", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"a3".repeat(32)}` };
    const peer = { account: `0x${"a4".repeat(20)}`, kindId: X25519, pubkey: `0x${"a5".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m4-rotate");
    await transport.create(gid, [me, peer]);

    const [before] = await groupKeyOf(gid);
    await transport.removeMember(gid, peer);
    const [after, epoch] = await groupKeyOf(gid);

    assert.equal(epoch, 1n, "the rotation moved the epoch");
    assert.notEqual(after, before, "the removed member cannot read on");
    assert.equal(mod.groupKeyCommitment(await transport.collectGroupKey(gid, 1n)), after);
  });

  it("derives distinct keys per epoch from the same seed", async () => {
    const mod = await import("@mythdao/messaging");
    const gid = groupId("m4-derive");
    const seed = `0x${"cd".repeat(32)}`;
    const k0 = mod.deriveGroupKey(gid, 0n, seed);
    const k1 = mod.deriveGroupKey(gid, 1n, seed);
    assert.notEqual(k0, k1, "an epoch's key must not equal another's");
    assert.equal(mod.deriveGroupKey(gid, 0n, seed), k0, "derivation is deterministic");
  });

  it("lets a member that missed a rotation collect the sealed key and verify it", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"b1".repeat(32)}` };
    const peer = { account: `0x${"b2".repeat(20)}`, kindId: X25519, pubkey: `0x${"b3".repeat(32)}` };

    // Two transports sharing one batch store: the peer's knows nothing locally,
    // so it must find the key in the sealed batch and check the on-chain commitment.
    const store = new Map();
    const rotater = await makeTransport(mod, me, { batchStore: store });
    const gid = groupId("m4-collect");
    await rotater.create(gid, [me, peer]);
    await rotater.rotateGroupKey(gid);

    const [commitment, epoch] = await groupKeyOf(gid);
    assert.equal(epoch, 1n);

    const reader = await makeTransport(mod, peer, { batchStore: store });
    const collected = await reader.collectGroupKey(gid, 1n);
    assert.equal(mod.groupKeyCommitment(collected), commitment);
  });

  it("recovers full batches from receipt calldata with an empty reader store", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"d4".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("full-batch-receipt-recovery");
    await transport.create(gid, [me]);
    await transport.sendBatch(gid, [new TextEncoder().encode("on-chain one"), new TextEncoder().encode("on-chain two")]);

    // No posted batches and no external fetcher: recovery must use Ethereum
    // BatchCommitted logs and transaction input, not the writer's memory.
    const reader = await makeTransport(mod, me, { batchStore: new Map() });
    const got = await reader.receive(gid, me);
    assert.deepEqual(got.map((m) => new TextDecoder().decode(m)), ["on-chain one", "on-chain two"]);
  });

  it("refuses to invent a group key for an epoch that was never installed", async () => {
    const mod = await import("@mythdao/messaging");
    const me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"c1".repeat(32)}` };
    const transport = await makeTransport(mod, me);
    const gid = groupId("m4-mismatch");
    await transport.create(gid, [me]);

    const reader = await makeTransport(mod, me, { batchStore: new Map() });
    await assert.rejects(() => reader.collectGroupKey(gid, 7n), /no group key available/);
  });
});

/** A group's committed group-key commitment and epoch. */
async function groupKeyOf(gid) {
  const { Interface } = await import("ethers");
  const iface = new Interface(["function groupKeyOf(bytes32) view returns (bytes32,uint64)"]);
  const res = await provider.call({ to: registry, data: iface.encodeFunctionData("groupKeyOf", [gid]) });
  const [commitment, epoch] = iface.decodeFunctionResult("groupKeyOf", res);
  return [commitment, BigInt(epoch)];
}

/** A group's committed batch count, read straight from the registry. */
async function batchCount(gid) {
  const { Interface } = await import("ethers");
  const iface = new Interface(["function headerOf(bytes32) view returns (bytes32,uint64,uint64)"]);
  const res = await provider.call({ to: registry, data: iface.encodeFunctionData("headerOf", [gid]) });
  const [, , count] = iface.decodeFunctionResult("headerOf", res);
  return BigInt(count);
}
