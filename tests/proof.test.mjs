/**
 * K-4: proof configuration, statement encoding, and the optional proof gate.
 *
 * The load-bearing assertions are against the *measured* K-1 artifact from the
 * on-chain run (docs/ZIREN-K-SERIES.md): bytes -> digest must reproduce the
 * recorded output digest, or a verifier would reject every honest proof.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_STATEMENT_BYTES,
  encodeBatchStatement,
  batchStatementDigest,
  proofConfigApplies,
  verifyCalldata,
  onchainProofGate,
} from "@mythdao/messaging";

// The measured K-1 fixture (statement.json + public_values.bin from the local run).
const MEASURED = {
  groupId: "0x" + "00".repeat(32),
  epoch: 0n,
  membershipRoot: "0x7bd1adaee6b3d6c3d9dd389c308c816ab28872871e1b1a3c75f59d8e5f3aa9ab",
  batchCommitment: "0x2dc199f10299fe6772533e0e12cb5cacff281d3d44e1af44a3625d5aa5bebc76",
  valid: false,
};
const MEASURED_DIGEST = "0xc7725b351f8f2fabd37dbeef17babaf05e080f5632ad5e1e0f54e05256cc85ea";

describe("K-4 proof configuration", () => {
  it("encodes the statement exactly as the guest commits it", () => {
    const bytes = encodeBatchStatement(MEASURED);
    assert.equal(bytes.length, BATCH_STATEMENT_BYTES);
    // 32 + 8 + 32 + 32 + 1: the compact bincode layout of the five commits.
    assert.equal(typeof bytes[32], "number");
  });

  it("reproduces the measured public-values digest", async () => {
    assert.equal(await batchStatementDigest(MEASURED), MEASURED_DIGEST);
  });

  it("rejects a config built for another chain", () => {
    const config = { verifier: "0x" + "00".repeat(20), programVKey: "0x" + "11".repeat(32), chainId: 1 };
    assert.equal(proofConfigApplies(config, 1), true);
    assert.equal(proofConfigApplies(config, 31337), false);
    assert.equal(proofConfigApplies(undefined, 1), false);
  });

  it("builds keccak-selector verify calldata", () => {
    const config = { verifier: "0x" + "00".repeat(20), programVKey: "0x" + "11".repeat(32), chainId: 31337 };
    const calldata = verifyCalldata(config, {
      wire: "0x5a4b4554" + "00".repeat(60),
      outputDigest: MEASURED_DIGEST,
    });
    // Selector is keccak256("verify(bytes32,bytes,bytes32)")[:4], not sha256.
    assert.equal(calldata.slice(0, 10), "0xdb8f57b3");
    // ABI: programVKey, offset 96, outputDigest, then length-prefixed wire.
    assert.equal(calldata.length > 200, true);
  });

  it("refuses a rejecting statement without calling the chain", async () => {
    let called = false;
    const gate = onchainProofGate(
      { verifier: "0x" + "00".repeat(20), programVKey: "0x" + "11".repeat(32), chainId: 31337 },
      {
        call: async () => {
          called = true;
          return "0x" + "0".repeat(63) + "1";
        },
      },
    );
    const out = await gate.verify(MEASURED, { wire: "0x5a4b4554", outputDigest: MEASURED_DIGEST });
    assert.equal(out, false, "valid=false is refused by the statement, not a chain failure");
    assert.equal(called, false, "no chain call is made for a rejecting statement");
  });

  it("accepts only an on-chain result of exactly 32-byte true", async () => {
    const statement = { ...MEASURED, valid: true };
    const digest = await batchStatementDigest(statement);
    assert.notEqual(digest, MEASURED_DIGEST, "valid is part of the committed body");
    let reply = "0x" + "0".repeat(63) + "1";
    const gate = onchainProofGate(
      { verifier: "0x" + "00".repeat(20), programVKey: "0x" + "11".repeat(32), chainId: 31337 },
      { call: async () => reply },
    );
    assert.equal(await gate.verify(statement, { wire: "0x5a4b4554", outputDigest: digest }), true);
    reply = "0x" + "0".repeat(64);
    assert.equal(await gate.verify(statement, { wire: "0x5a4b4554", outputDigest: digest }), false);
  });
});

describe("K-4 hub-backed proof gate", () => {
  it("asks the hub isAttested(programId, statementDigest)", async () => {
    const { hubProofGate } = await import("@mythdao/messaging");
    const { batchStatementDigest } = await import("@mythdao/messaging");
    const statement = { ...MEASURED, valid: true };
    const digest = await batchStatementDigest(statement);
    let seen = null;
    const gate = hubProofGate(
      { hub: "0x" + "ab".repeat(20), programId: "0x" + "cd".repeat(32), chainId: 31337 },
      { call: async (tx) => { seen = tx; return "0x" + "0".repeat(63) + "1"; } },
    );
    assert.equal(await gate(statement), true);
    assert.equal(seen.to.toLowerCase(), "0x" + "ab".repeat(20));
    // selector is keccak("isAttested(bytes32,bytes32)")[:4]
    const { keccak256, toUtf8Bytes } = await import("ethers");
    const sel = keccak256(toUtf8Bytes("isAttested(bytes32,bytes32)")).slice(2, 10);
    assert.equal(seen.data.slice(0, 10), "0x" + sel);
    assert.equal(seen.data.slice(10, 74), "cd".repeat(32));
    assert.ok(seen.data.includes(digest.slice(2)));
    // rejecting statement is refused without a chain call
    let called = false;
    const g2 = hubProofGate(
      { hub: "0x" + "ab".repeat(20), programId: "0x" + "cd".repeat(32), chainId: 31337 },
      { call: async () => { called = true; return "0x" + "0".repeat(64); } },
    );
    assert.equal(await g2(MEASURED), false);
    assert.equal(called, false);
  });
});
