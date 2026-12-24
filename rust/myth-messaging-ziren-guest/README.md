# Ziren K-1 guest

Build with Ziren's pinned nightly toolchain:

```sh
cargo +nightly-2026-09-17 check --manifest-path rust/myth-messaging-ziren-guest/Cargo.toml
```

The guest uses the same `myth-messaging` codec and validation predicates as the native node. It commits group id, epoch, membership root, batch commitment, and validity. Witness serialization is currently the raw `zkm_zkvm::io` stream consumed by `main.rs`; a host writer and actual proof generation are still required before claiming K-1.
