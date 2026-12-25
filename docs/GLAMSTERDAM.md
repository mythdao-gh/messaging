# Glamsterdam: what it changes for the verifier

Researched 2026-12-24, plus a local measurement on `anvil --hardfork amsterdam`
(Foundry 1.8.3). This is the fork to test against the moment it reaches
Ethereum, and the execution-layer changes that matter to the compact-shrink
verifier are already live on Sepolia and supported in Anvil.

## Timeline (as of 2026-12-24)

| Network | Activation | Notes |
| --- | --- | --- |
| Sepolia | 2026-10-06 (epoch 353,024) | live |
| Hoodi | 2026-12-15 (epoch 143,616) | live; gas limit raised to 200M at the fork |
| Mainnet | **2027-01-26 14:40:23 UTC** (epoch 505,600) | confirmed at ACDE #251; 200M gas limit scheduled from the fork |

Ethereum Foundation posts: [Glamsterdam testnet announcement](https://blog.ethereum.org/2026/09/17/glamsterdam-testnet-announcement),
[Hoodi reschedule](https://blog.ethereum.org/2026/12/01/glamsterdam-hoodi-reschedule).
Tracker: [forkcast.org/upgrade/glamsterdam](https://forkcast.org/upgrade/glamsterdam).

## Execution-layer EIPs that touch the verifier

| EIP | Change | Effect on the verifier |
| --- | --- | --- |
| [EIP-7928](https://eips.ethereum.org/EIPS/eip-7928) BALs | Block-level access lists, parallel validation | none directly; makes large blocks cheaper to build |
| [EIP-7732](https://eips.ethereum.org/EIPS/eip-7732) ePBS | enshrined proposer-builder separation | none |
| [EIP-7976](https://eips.ethereum.org/EIPS/eip-7976) calldata floor | floor goes from 10/40 to **64/64 gas per calldata byte** | raises the floor for the 246,750-byte raw packet to ~15.82M gas (see below) |
| [EIP-7981](https://eips.ethereum.org/EIPS/eip-7981) access-list data cost | flat 64 gas/byte surcharge on access lists | only if tx access lists are used (we do not) |
| [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037) state creation | separate, higher state-creation gas dimension | slightly higher deployment cost (43 contracts) |
| [EIP-8038](https://eips.ethereum.org/EIPS/eip-8038) state access | higher cold account/storage access costs | slightly higher verification and deployment cost |
| [EIP-7954](https://eips.ethereum.org/EIPS/eip-7954) contract size | code limit 24 KiB -> **64 KiB**, initcode 48 -> 128 KiB | the 37-kernel verifier fits comfortably, and could be built less split |
| [EIP-8261](https://eips.ethereum.org/EIPS/eip-8261) gas limit schedule | default block gas limit target **200M** | the 16.7M per-transaction cap (EIP-7825, Osaka) is gone; a single tx can use the block limit |

The two that matter most: **the per-transaction cap that forced a 2-transaction
split is gone** (block limit 200M post-fork), and **the calldata floor rises**.

## Measured on Anvil today (`--hardfork amsterdam`)

Foundry 1.8.3 supports `--hardfork amsterdam`. Measured the same K-1
compact-shrink artifacts that were measured on Osaka:

| Route | Packet bytes | Osaka gas | Amsterdam gas (measured) |
| --- | --- | --- | --- |
| Raw one-tx payload | 246,750 | 15,299,223 | **15,299,323** (+100) |
| Depth-first Merkle | 203,358 | 14,743,006 | **14,743,106** (+100) |
| Deployment (43 contracts) | — | 141,407,940 | **141,415,540** (+7,600) |

The tiny deltas are EIP-8038/8037 state-access repricing; Anvil 1.8.3's
Amsterdam does not yet apply EIP-7976's floor (the reported `eip7623_floor`
still uses the Osaka 10/40 formula). Under the final Glamsterdam rules:

- **Raw one-tx**: floor = 21,000 + 64 * 246,884 ≈ **15.82M gas** (binds above
  the 15.30M execution cost). Still far below the 200M block limit.
- **Depth-first**: floor = 21,000 + 64 * 90,788 ≈ 5.83M, below the 14.74M
  execution cost, so **unchanged at 14.74M**.

So post-Glamsterdam: **depth-first is the cheapest one-transaction route
(14.74M)**, raw is ~15.82M, and neither needs splitting. The 2-tx split remains
available but is no longer necessary.

## When it rolls out: test checklist

Anvil 1.8.3 already runs Amsterdam, so the local harness can be exercised now:

```sh
anvil --hardfork amsterdam --port 18601
# run the verifier measurement (cap argument is now the block limit):
python3 contracts/ziren-shrink-verifier/native/measure.py \
  --build "$BUILD" --fixtures "$FIXTURES" --rpc http://127.0.0.1:18601 \
  --out "$OUT" --skip-checkpoints --verification-gas-limit 16777216
```

As Foundry and clients land EIP-7976/8037/8038 and the 200M gas limit:

1. Re-run the raw, depth-first, split, and gateway measurements on
   `--hardfork amsterdam` with a current Foundry (>= 1.8.5 for the `cast run
   --evm-version amsterdam` fix and the EIP-8037 estimator fix in 1.8.3+).
2. Expect the calldata floor to bind for the raw packet: raise the receipt gas
   to ~15.9M and confirm a single transaction still succeeds (it will, with
   200M block limit).
3. Confirm `--enable-tx-gas-limit` is no longer a restriction on Amsterdam
   (the cap equals the block limit), and remove the split-transaction path from
   the default recommendation.
4. On mainnet after 2027-01-26, measure against a real block gas limit
   schedule (EIP-8261 raises from 60M to 200M over hours).

## Other notes

- `eth_estimateGas` on Amsterdam Anvil had a bug returning 21,000 for a
  transfer to a new account (EIP-8037 state gas missing); fixed in Foundry
  1.8.3/1.8.5 era (foundry#17428 / #17432). Not relevant to our view-call
  verification but worth knowing for deployment tooling.
- EIP-7954's 64 KiB code limit means the 37-kernel split could be coarsened
  (fewer, larger kernels) if deployment gas ever matters; verification gas is
  dominated by the WHIR checks, not the kernel count.
- The `cast run` wrapper before Foundry 1.8.5 needs `--evm-version amsterdam`.
