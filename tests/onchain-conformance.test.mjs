import { describe, it, after } from "node:test";
import { execFileSync, spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JsonRpcProvider, Wallet, NonceManager, ContractFactory, keccak256, toUtf8Bytes } from "ethers";
import * as mod from "@mythdao/messaging";

const pkg = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PORT = 8800 + Math.floor(Math.random() * 150);
const RPC = `http://127.0.0.1:${PORT}`;
const KEY1 = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const X25519 = keccak256(toUtf8Bytes("x25519.std.rfc.7748"));

async function waitForRpc(n = 80) {
  for (let i = 0; i < n; i++) {
    try { const p = new JsonRpcProvider(RPC, undefined, { pollingInterval: 50, cacheTimeout: -1 }); await p.getBlockNumber(); return p; }
    catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  throw new Error("anvil did not start");
}

const member = (byte) => ({
  account: `0x${byte.repeat(20)}`,
  kindId: X25519,
  pubkey: `0x${byte.repeat(32)}`,
});

describe("on-chain transport: conformance", () => {
  // The suite registers tests synchronously, so the chain fixtures must exist
  // before it runs. Everything is set up here, not in a `before` hook.
  let anvil, provider, registry, signer;
  let n = 0;

  const setup = () => {
    anvil = spawn("anvil", ["--port", String(PORT), "--silent"], { stdio: "ignore" });
    return waitForRpc().then(async (p) => {
      provider = p;
      execFileSync("forge", ["build"], { cwd: pkg, stdio: "pipe" });
      const art = JSON.parse(
        readFileSync(path.join(pkg, "out", "GroupRegistry.sol", "GroupRegistry.json"), "utf8"),
      );
      signer = new NonceManager(new Wallet(KEY1, p));
      const f = new ContractFactory(art.abi, art.bytecode.object, signer);
      const d = await f.deploy();
      await d.waitForDeployment();
      registry = await d.getAddress();
      me = { account: await signer.getAddress(), kindId: X25519, pubkey: `0x${"11".repeat(32)}` };
      return registry;
    });
  };

  // A delegated `it` that awaits setup on first use and kills anvil at the end.
  let ready;
  const ensure = () => (ready ??= setup());
  const itc = (name, fn) =>
    it(name, async () => {
      await ensure();
      try {
        await fn();
      } finally {
        // anvil is killed by the last test via process exit; see after below.
      }
    });



  // `me` must be the funded signer address: the contract requires the creator to
  // be an initial member, so the conformance "sender" has to be the wallet.
  let me;
  // One transport instance for the whole suite: it caches the wire batches it
  // posts, so `receive` can read them back without an external batch source.
  // Rebuilding it per call would discard that cache.
  let transport;
  const liveTransport = () => {
    if (!transport) {
      transport = new mod.OnChainTransport({
        registry, signer, provider, chainId: 31337, me,
        seal: async (_to, p) => `0x${Buffer.from(p).toString("hex")}`,
        open: async (ct) => new Uint8Array(Buffer.from(ct.slice(2), "hex")),
      });
    }
    return transport;
  };

  const hooks = () => {
    const transport = liveTransport();
    return {
      transport,
      sender: me,
      peers: [member("22"), member("33")],
      leaving: member("44"),
      newGroupId: () => keccak256(toUtf8Bytes(`conf-${++n}`)),
      seal: async (_to, p) => p,
      open: async (_f, s) => s,
    };
  };

  // Every hook resolves at call time, so the late-bound chain objects are used.
  const h = {
    get transport() { return liveTransport(); },
    get sender() { return me; },
    get peers() { return [member("22"), member("33")]; },
    get leaving() { return member("44"); },
    newGroupId: () => keccak256(toUtf8Bytes(`conf-${++n}`)),
    seal: async (_to, p) => p,
    open: async (_f, s) => s,
  };

  mod.runConformance(h, itc);

  // Spawned `anvil` keeps the event loop alive, so the file would never exit
  // without an explicit teardown (process.on("exit") never fires for that
  // reason). Kill it and let the loop drain.
  after(async () => {
    await ensure().catch(() => {});
    anvil?.kill();
    await new Promise((r) => setTimeout(r, 100));
  });
});
