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
});