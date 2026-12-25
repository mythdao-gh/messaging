/**
 * `@mythdao/messaging` — one group-messaging interface, two transports.
 *
 * Plan: `PLAN-private-messaging.md` (v4) in the eth workspace.
 *
 * - `MessagingTransport` is the interface both transports implement.
 * - The decision functions in `keys.ts` are pure and are the seam a future ZK
 *   layer (K-1/K-2) replaces with proofs.
 * - `conformance.ts` is the shared test suite every transport must pass.
 */
export * from "./types.js";
export * from "./keys.js";
export * from "./batch.js";
export * from "./onchain.js";
export { runConformance } from "./conformance.js";
export type { ConformanceHooks } from "./conformance.js";
export * from "./recipients.js";
export * from "./groupkey.js";
export * from "./mls.js";
export * from "./mls-chain.js";
export * from "./proof.js";
export * from "./cipher.js";
export * from "./cipher-frodo.js";
