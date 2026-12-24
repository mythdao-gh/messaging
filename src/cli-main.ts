#!/usr/bin/env node
/**
 * `myth-msg` — list groups and read them through either transport.
 *
 *   myth-msg list
 *   myth-msg create --transport ethereum --members 0xA,0xB
 *   myth-msg describe <groupId>
 *   myth-msg read <groupId> [--since <position>]
 *
 * Configuration is env-driven so it composes with a dev Anvil in one line:
 *
 *   MYTH_ACCOUNT     required; the account this CLI acts as
 *   MYTH_RPC         on-chain: RPC url (default http://127.0.0.1:8545)
 *   MYTH_REGISTRY    on-chain: the deployed GroupRegistry address
 *   MYTH_KEY         on-chain: private key that pays for writes
 *   MYTH_STATE       state file (default ~/.myth-msg/state.json)
 *
 * The MLS transport is not wired here because an MLS client cannot be rebuilt
 * from a JSON file: its state is the *whole ratchet tree*, not a few fields, and
 * persisting it is a real design decision (encrypted at rest, or derived from a
 * seed) that this minimal tool should not make for you. `list`/`describe` still
 * show MLS groups recorded in the state file, and the on-chain path is fully
 * usable end to end.
 */
import { JsonRpcProvider, Wallet, NonceManager, keccak256, toUtf8Bytes } from "ethers";
import type { Address, Hex } from "@mythdao/contract-api";
import { OnChainTransport, type WireBatch } from "./index.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import type { CliState } from "./cli.js";
import {
  loadState,
  saveState,
  newGroupId,
  formatGroup,
} from "./cli.js";

const account = process.env.MYTH_ACCOUNT as Address | undefined;
const registry = process.env.MYTH_REGISTRY as Address | undefined;
const key = process.env.MYTH_KEY;
const rpc = process.env.MYTH_RPC ?? "http://127.0.0.1:8545";
const stateFile = process.env.MYTH_STATE ?? `${process.env.HOME}/.myth-msg/state.json`;

const USAGE = `myth-msg — one CLI, both transports

usage:
  list
  create --transport ethereum
  describe <groupId>
  send <groupId> <message...>
  read <groupId> [--since <position>]

environment:
  MYTH_ACCOUNT   account this CLI acts as (required)
  MYTH_REGISTRY  deployed GroupRegistry address (on-chain commands)
  MYTH_KEY       private key that pays for writes (on-chain commands)
  MYTH_RPC       RPC url (default http://127.0.0.1:8545)
  MYTH_STATE     state file (default ~/.myth-msg/state.json)

The on-chain transport is usable end to end. MLS groups recorded in the state
file are listed and described, but an MLS client cannot be rebuilt from a JSON
file: its state is a ratchet tree, and persisting that is a design decision this
tool does not make for you.
`;

async function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || command === "help" || command === "--help") {
    console.log(USAGE);
    return;
  }
  if (!account) throw new Error("MYTH_ACCOUNT is required");

  const state = await loadState(stateFile, account);
  const isZero = (hex: string) => /^0x0+$/.test(hex);
  if (isZero(state.pubkey) || isZero(state.secretKey)) {
    const pair = await ml_kem768.keygen();
    state.pubkey = `0x${Buffer.from(pair.publicKey).toString("hex")}`;
    state.secretKey = `0x${Buffer.from(pair.secretKey).toString("hex")}`;
    await saveState(stateFile, state);
  }

  switch (command) {
    case "list": {
      const entries = Object.entries(state.groups);
      if (entries.length === 0) {
        console.log("no groups yet");
        return;
      }
      for (const [id, g] of entries) console.log(formatGroup(id, g));
      return;
    }

    case "create": {
      const transport = flag(rest, "--transport") ?? "ethereum";
      if (transport !== "ethereum") {
        throw new Error(`only the on-chain transport is wired here; got ${transport}`);
      }
      const t = await onChain(state);
      const id = newGroupId(account!);
      const me = { account, kindId: kindIdOf(state.kindName), pubkey: state.pubkey };
      await t.create(id, [me]);
      state.groups[id] = { transport: "ethereum", epoch: "0" };
      await saveState(stateFile, state);
      console.log(id);
      console.error("cipher: ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305");
      return;
    }

    case "describe": {
      const id = rest[0] as Hex | undefined;
      if (!id) throw new Error("describe needs a group id");
      if (state.groups[id]?.transport === "mls") {
        console.log(JSON.stringify(state.groups[id]));
        return;
      }
      const t = await onChain(state);
      const described = await t.describe(id);
      console.log(
        JSON.stringify(
          { id: described.id, epoch: described.epoch.toString(), members: described.members },
          null,
          2,
        ),
      );
      return;
    }

    case "send": {
      const id = rest[0] as Hex | undefined;
      if (!id) throw new Error("send needs a group id");
      const text = rest.slice(1).join(" ");
      if (!text) throw new Error("send needs a message");
      const t = await onChain(state);
      const messageId = await t.send(id, new TextEncoder().encode(text));
      // Persist the posted batch: the next invocation is a fresh process, and
      // without it `read` would have nothing to verify the calldata against.
      const posted = t.postedBatches?.() ?? [];
      for (const [k, v] of posted) {
        state.posted[k] = JSON.parse(
          JSON.stringify(v, (_key, value) => (typeof value === "bigint" ? value.toString() : value)),
        ) as { header: unknown; entries: unknown[] };
      }
      const described = await t.describe(id);
      if (state.groups[id]) state.groups[id].epoch = described.epoch.toString();
      await saveState(stateFile, state);
      console.log(messageId);
      console.error("cipher: ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305");
      return;
    }

    case "read": {
      const id = rest[0] as Hex | undefined;
      if (!id) throw new Error("read needs a group id");
      if (state.groups[id]?.transport === "mls") {
        throw new Error("MLS reading needs the client's ratchet tree, not a JSON state file");
      }
      const t = await onChain(state);
      const since = flag(rest, "--since");
      const cursor = since === undefined ? undefined : { position: BigInt(since) };
      const messages = await t.receive(
        id,
        { account: account!, kindId: kindIdOf(state.kindName), pubkey: state.pubkey },
        cursor,
      );
      for (const m of messages) console.log(new TextDecoder().decode(m));
      console.error(`${messages.length} message(s)`);
      console.error("cipher: ML-KEM-768 + HKDF-SHA256 + XChaCha20-Poly1305");
      return;
    }

    default:
      throw new Error(`unknown command ${command}\n\n${USAGE}`);
  }
}

/** Build the on-chain transport, restoring posted batches from the state file. */
async function onChain(state: CliState): Promise<OnChainTransport> {
  if (!registry) throw new Error("MYTH_REGISTRY is required for the on-chain transport");
  if (!key) throw new Error("MYTH_KEY is required for the on-chain transport");

  // ethers' receipt uses `hash`; the interface expects `transactionHash`.
  const provider = new JsonRpcProvider(rpc, undefined, { pollingInterval: 200, cacheTimeout: -1 });
  const signer = new NonceManager(new Wallet(key, provider));
  // Restore the batches this CLI posted in earlier invocations, so `read` can find
  // them without an indexer. A real deployment supplies `fetchBatch` instead.
  // Batches are JSON-safe in the state file (epochs and nonces are strings there,
  // since JSON cannot hold a BigInt); restore them to the transport's shape.
  const store = new Map(
    Object.entries(state.posted).map(([k, v]) => [k, reviveBatch(v as unknown as SerializedBatch)] as const),
  );
  return new OnChainTransport({
    registry,
    signer,
    provider: provider as unknown as import("@mythdao/contract-api").ReadProvider,
    chainId: 31337,
    me: { account: account!, kindId: kindIdOf(state.kindName), pubkey: state.pubkey },
    ...(await cipherFor(state)),
    batchStore: store,
  });
}

/** ML-KEM-768 and FrodoKEM-1344 by default; no plaintext fallback. */
async function cipherFor(state: CliState) {
  const { createDefaultKemCipher, memberKeyHash } = await import("./index.js");
  const me = { account: account!, kindId: kindIdOf(state.kindName), pubkey: state.pubkey };
  const cipher = await createDefaultKemCipher({
    secretKeys: { [memberKeyHash(me).toLowerCase()]: Buffer.from(state.secretKey.slice(2), "hex") },
  });
  return { seal: cipher.seal.bind(cipher), open: cipher.open.bind(cipher) };
}

/** A wire batch as JSON: bigint fields become decimal strings. */
type SerializedBatch = {
  header: { groupId: Hex; epoch: string; membershipRoot: Hex; nonce: string; kind?: string };
  entries: unknown[];
};

/** Restore a persisted batch, converting bigint fields back. */
function reviveBatch(b: SerializedBatch): WireBatch {
  return {
    header: {
      groupId: b.header.groupId,
      epoch: BigInt(b.header.epoch),
      membershipRoot: b.header.membershipRoot,
      nonce: BigInt(b.header.nonce),
      kind: b.header.kind === "group-key" ? "group-key" : "message",
    },
    entries: b.entries as WireBatch["entries"],
  };
}

function kindIdOf(name: string): Hex {
  return keccak256(toUtf8Bytes(name)) as Hex;
}

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i === -1 ? undefined : args[i + 1];
}

main().catch((e) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});
