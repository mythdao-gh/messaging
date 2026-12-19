import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runConformance } from "@mythdao/messaging";
import { keccak256, toUtf8Bytes } from "ethers";
import { InMemoryTransport } from "./support/in-memory-transport.mjs";

const X25519 = keccak256(toUtf8Bytes("x25519.std.rfc.7748"));

/**
 * The conformance suite must be passable by *some* transport, or it is not a
 * spec. This runs it against the reference in-memory transport, which is also
 * the fixture the on-chain and MLS transports will be checked against.
 */
describe("conformance suite", () => {
  let n = 0;
  const member = (byte) => ({
    account: `0x${byte.repeat(20)}`,
    kindId: X25519, // the known kind the suite also uses for its malformed-key case
    pubkey: `0x${byte.repeat(32)}`,
  });

  const hooks = () => {
    const transport = new InMemoryTransport();
    return {
      transport,
      sender: member("11"),
      peers: [member("22"), member("33")],
      leaving: member("44"),
      newGroupId: () => `0x${(++n).toString(16).padStart(64, "0")}`,
      seal: async (_to, plaintext) => plaintext,
      open: async (_from, sealed) => sealed,
    };
  };

  // Built eagerly: the suite registers its tests synchronously, so the fixture
  // must exist before `runConformance` is called.
  const h = hooks();

  // `it` is injected so the suite is runner-agnostic (plan §4).
  runConformance(h, (name, fn) => it(name, fn));
});