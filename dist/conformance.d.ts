import type { Member, MessagingTransport } from "./types.js";
export interface ConformanceHooks {
    transport: MessagingTransport;
    sender: Member;
    peers: Member[];
    /** A member that will be removed; must start as a member. */
    leaving: Member;
    /** Make a fresh, empty group id for each test. */
    newGroupId(): `0x${string}`;
    /** Encrypt for a member (transport-agnostic: the test supplies a cipher). */
    seal(to: Member, plaintext: Uint8Array): Promise<Uint8Array>;
    /** Decrypt for a member. */
    open(from: Member, sealed: Uint8Array): Promise<Uint8Array>;
}
type Test = (name: string, fn: () => Promise<void>) => void;
/**
 * Run the suite against a transport.
 *
 * `it` is injected rather than imported so the same file works under
 * `node:test`, vitest, or a custom runner.
 */
export declare function runConformance(hooks: ConformanceHooks, it: Test): void;
export {};
