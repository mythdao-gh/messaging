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
