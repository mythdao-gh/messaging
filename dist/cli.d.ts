/** A cipher, expressed the way the transports want it. */
export interface Cipher {
    seal(to: {
        account: string;
        kindId: string;
        pubkey: string;
    }, plaintext: Uint8Array): Promise<`0x${string}`>;
    open(ciphertext: `0x${string}`): Promise<Uint8Array>;
}
/**
 * Development cipher: no encryption.
 *
 * Exists so the CLI runs against Anvil with no key management. Loud about being
 * plaintext by design — see the note at the top of the file.
 */
export declare const passThroughCipher: Cipher;
/** The CLI's working set, as a JSON document. */
export interface CliState {
    version: 1;
    /** The account this CLI acts as. */
    account: `0x${string}`;
    /** Its encryption key kind (a convention-pinned name) and public key. */
    kindName: string;
    pubkey: `0x${string}`;
    /** ML-KEM-768 secret key; this file must be mode 0600. */
    secretKey: `0x${string}`;
    /** Groups this CLI knows about. */
    groups: Record<string, {
        transport: "ethereum" | "mls";
        epoch: string;
    }>;
    /** Wire batches this process posted, keyed `groupId:nonce` (on-chain). */
    posted: Record<string, {
        header: unknown;
        entries: unknown[];
    }>;
}
/** A fresh state for an account. */
export declare function emptyState(account: `0x${string}`): CliState;
/** Load state, or start fresh. Refuses a state file others can read. */
export declare function loadState(file: string, account: `0x${string}`): Promise<CliState>;
/** Write state with restrictive permissions. */
export declare function saveState(file: string, state: CliState): Promise<void>;
/** A new group id from the creator and a fresh nonce (plan §1). */
export declare function newGroupId(creator: `0x${string}`, nonce?: Uint8Array): `0x${string}`;
/** One group's summary, for `list`. */
export declare function formatGroup(id: string, g: {
    transport: string;
    epoch: string;
}): string;
/** The note printed whenever plaintext mode is in play. */
export declare const PLAINTEXT_WARNING = "warning: cipher is 'pass-through' \u2014 messages are NOT encrypted and are readable on chain";
