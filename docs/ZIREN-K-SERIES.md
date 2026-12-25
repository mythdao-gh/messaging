# Ziren and the K series

Status: K-1 and K-2 proofs generate and verify natively with Ziren. K-2 executes sender-anonymous membership and batch authorship with the same public statement as K-1. The hash-based on-chain verifier is selected and its exporter is integrated; its compact Keccak packet is still being generated locally.

## Why Ziren first

Ziren executes ordinary Rust or Go guests compiled to MIPS32r2. That lets the first proof preserve the existing pure messaging decisions instead of translating them into a hand-written circuit immediately. Ziren 2.x uses hash-based commitments over the 31-bit KoalaBear field with Poseidon2, shard proving, and a recursion tree. The final native verifier checks a compressed proof. Ziren's proof agility leaves room for different terminal verification routes; the on-chain route must be selected explicitly rather than assumed from the existence of a native proof.

Research references:

- https://docs.zkm.io/
- https://docs.zkm.io/design/prover-architecture/prover-architecture.html
- https://www.zkm.io/whitepaper/ziren
- https://www.zkm.io/blog/ziren-2-1
- https://github.com/ProjectZKM/Ziren

## K-1 statement

Private witness: member accounts, kind ids, public keys, the ordered batch plan, and sender key material. Public statement: group id, epoch, membership root, batch commitment, and a boolean result.

The guest checks:

1. Canonical member ordering and the exact membership root.
2. Every key is present, nonempty, and the required length for a pinned known kind.
3. Every message is sealed to every member exactly once.
4. The sender is an authorized member.
5. The canonical batch commitment matches the public commitment.

A false statement must never produce an accepting proof. The prover API rejects invalid input before invoking the heavyweight prover; the guest independently repeats the checks so this is not a host-only gate.

## K-2 statement

The public input remains group id, epoch, membership root, and batch commitment. The witness contains one member inclusion proof and sender identity. The guest proves that some current member authored the batch without committing the sender account publicly.

K-2 is implemented as `rust/myth-messaging-ziren-k2-guest`. Its private witness contains the complete member list and sender index; the guest checks that the selected member authored the batch. The sender account and sender index are not committed publicly. It uses the existing sorted-array membership root directly, not a substitute Merkle tree. The host runs it with `ZIREN_K2=1`; adding `ZIREN_PROVE=1` generates and verifies its proof.

The K-1 host can export a compressed proof and public values with `ZIREN_EXPORT_DIR`. The selected on-chain route is Ziren 2.1 compact shrink over WHIR with Keccak-256, using the OPSuccinct `ziren-shrink-verifier` exporter and Solidity verifier. The compact terminal is a separate 128-bit proof with substantial CPU grinding; native verification alone is not an on-chain verification result.

## K-3: MLS over the chain record

`src/mls-chain.ts` implements `MlsRelay` over the on-chain batch record, so an
MLS session runs on the same storage the KEM transport writes — same calldata,
same commitment, same ordering, and therefore the same K-2 sender-anonymity
statement. MLS ciphertext is group-addressed, so a batch duplicates one
ciphertext per member entry (shape-valid; K-1's "sealed to every member exactly
once" predicate counts entries, not distinct bytes). Welcomes and key packages
ride the same record as prefixed carries. `OnChainTransport.sendRawBatch` is the
writer path that skips per-member KEM sealing, and `fetchReceiptBatch` exposes
receipt recovery for relays without in-process state.

Three dense-position assumptions in `src/mls.ts` were fixed along the way and
are covered by tests: the message id was the first 32 bytes of the ciphertext
(always the group id for a PrivateMessage) instead of a digest; self-posted
commits were re-processed on read; and the own-message position assumed a dense
0..N-1 log rather than the relay-assigned position.

## K-4: proof configuration

`src/proof.ts` packages the verifying key and verifier deployment so enabling
proofs is a configuration change. It encodes the 105-byte K-1/K-2 public
statement exactly as the guest commits it, reproduces the measured artifact
digest (`sha256(body)`, bincode's u64 length prefix excluded), and builds
keccak-selector `verify(programVKey, wire, outputDigest)` calldata. A
deployment without a `ProofConfig` keeps the committed-list behavior; one with
an `onchainProofGate` requires an accepted proof of a *valid* statement.

**K-1 statement correctness fix (2026-12-24):** the original K-1 guest read
fixed arrays with `read::<[u8; N]>()`, which Ziren deserializes as
length-prefixed sequences, so the K-1 statement that was proven and measured on
chain had `valid=false` and a garbled membership root (this was discovered while
implementing K-4's statement encoding, which reproduced the artifact's digest).
The guest now reads length-prefixed byte vectors and the host writes them; K-1
executes and commits `valid=true` with the correct root and commitment. K-2 was
already correct. The on-chain gas measurements below are unchanged in shape —
the same verifier, packet format, and statement size — but a fresh packet for
the corrected statement should be generated before any deployment.

## On-chain K-1 verification (measured, 2026-12-24)

The K-1 compact-shrink packet was verified in one transaction on a local capped Osaka Anvil (EIP-7825 enforcement on, `anvil --hardfork osaka --enable-tx-gas-limit`), using the generated `ziren-shrink-verifier` build (37 native kernels + WHIR tail + closing module):

- One-transaction raw packet (246,750 bytes): **15,299,223 gas** (91.2% of the 16,777,216 cap); fits a mainnet transaction.
- Depth-first Merkle multiproof packet (203,358 bytes): **14,743,006 gas** (87.9% of the cap).
- Two-transaction split: prepare 12,347,612 + verify 4,827,420 = 17,175,032 total (both receipts status 1); use when the packet must not sit above ~12M gas in one call.
- Deployment: 141,407,940 gas once (43 contracts). Every native checkpoint matched the independent Python reference and the final transcript matched the Rust export.
- Negative tests (keccak selector `verify(bytes32,bytes,bytes32)`): tampered packet, wrong `programVKey`, and tampered `outputDigest` all revert; the genuine packet returns 1 via `eth_call`.

Proving cost note: the compact terminal took ~33 minutes wall time on an M3 Ultra (22-core WHIR grinding) after the compressed proof existed. Compressed (non-shrink) proofs are much cheaper to generate; the shrink is only needed for the hash-based on-chain terminal. A transcript-hot-path patch in the local Ziren checkout (reading `ZIREN_TRACE_SHRINK_TRANSCRIPT` once per challenger instead of per fold) removed a measurable slowdown in grinding; upstream Ziren still checks it per fold.

Environment requirements for reproduction: solc 0.8.30 (npm `solc` package works through a thin CLI wrapper; the `EAGAIN` stdin failure of `solcjs` under parallel kernel compilation is worked around by fully draining stdin), Python venv with `pycryptodome`, and the exporter's pinned Ziren revision.

## Alternate hash-based provers (researched, 2026-12-24)

For larger or faster proof workloads, candidates with production on-chain verifiers:

- **SP1 (Succinct)** — RISC-V zkVM, STARK recursion over small field, but the on-chain route wraps in Groth16/PLONK (~275-280k gas) via deployed `SP1VerifierGateway`. Not hash-based on-chain; faster proving via precompiles and a GPU/network prover. Best fit if we accept a pairing wrapper for production.
- **RISC Zero 3.x** — RISC-V zkVM with Groth16 on-chain verifier (`RiscZeroGroth16Verifier`, ~250-300k gas band). Recent v3.2.0 fixed soundness issues requiring receipt regeneration; on-chain version pinning matters. Not hash-based on-chain.
- **Binius64** — binary-field hash-based SNARK; a community `binius-solidity-verifier` verifies a real ~387 KB keccak preimage proof on-chain (~41 KB of verifier contracts, SHA-256 precompile-based transcript). Directly hash-based with no trusted setup, matching our design goals, but the verifier ecosystem is young and the on-chain route is not yet maintained by the Binius team.
- **Polygon Plonky3-based / custom WHIR** — same family as Ziren's terminal; any Keccak/WHIR commitment scheme can in principle be exported to Solidity the same way OPSuccinct does for Ziren.

See `docs/GLAMSTERDAM.md` for the fork's execution-layer changes and a measured
Amsterdam comparison (the 16.7M per-transaction cap is gone; a 200M block limit
is scheduled; EIP-7976 raises the calldata floor so depth-first becomes the
cheapest one-transaction route).

Recommendation: keep Ziren compact shrink as the primary hash-based route (measured above). For production workloads where proving time dominates, evaluate SP1/RISC Zero wrapped routes as a secondary verifier behind the same statement interface, keeping the K-1/K-2 public statement as the portability boundary. Binius64 is the strongest hash-based alternative if its Solidity verifier matures.

## K-3 and K-4

After K-1/K-2, an MLS session can run over the chain's ordered, sender-anonymous record. The transport's storage and interface should not change. K-4 packages the selected verifying key and verifier deployment so enabling proofs is a configuration change; a deployment without proofs retains the current committed-list behavior.

## Clean migration

Verified-zkEVM `clean` is a Lean 4 embedded circuit DSL for AIR/PLONK/R1CS-style targets with co-located soundness and completeness proofs. It is a dedicated circuit backend, not a drop-in Rust VM replacement.

The migration boundary is the statement above, not Ziren's MIPS instruction trace. A future Clean circuit must accept the same public inputs and enforce the same canonical encoding and decision predicates. Shared vectors test equality of statements and outputs. The Ziren proof remains useful during migration as an independent reference implementation.

References:

- https://github.com/Verified-zkEVM/clean
- https://github.com/Verified-zkEVM/clean/blob/main/doc/proving-guide.md

## Delivery gates

1. Pure native batch-decision library and vectors pass.
2. Guest execution produces the expected public statement for valid and invalid witnesses.
3. Ziren proof generation and native verification pass for a small group.
4. A Solidity verifier route is measured and selected; native verification alone is not an on-chain integration.
5. K-2 membership proof semantics are pinned before sender anonymity is advertised.
6. Clean work starts only after the statement and vectors are stable.
