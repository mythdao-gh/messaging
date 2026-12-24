/**
 * `myth-msg` — one CLI, both transports (plan §5 M-6).
 *
 * Lists groups and reads them through **either** transport. Built once, against
 * the shared interface: nothing here reaches for an on-chain- or MLS-specific
 * method, because the package's whole claim is that a caller who does not know
 * the transport still works. Where a command needs something only one transport
 * has (a group key), that is stated rather than hidden.
 *
 * ## State
 *
 * A CLI is a fresh process per invocation, and both transports are
 * client-stateful: the on-chain one needs a member's key plus the batches it
 * posted, and MLS needs the per-client tree. So the working set is a small JSON
 * file, portable rather than a database. It holds key material, so the file must
 * not be readable by other users — the same rule a wallet keyfile follows.
 *
 * ## Ciphers
 *
 * The transport never encrypts (plan §3: it is handed already-sealed payloads),
 * so a tool needs a cipher to be useful. The default is `pass-through`, which
 * means **messages are readable on chain**. The CLI says so on every command that
 * would otherwise imply confidentiality, because a quiet default that looks
 * encrypted would be the most dangerous thing in the tool.
 */
import { readFile, writeFile, mkdir, stat } from "node:fs/promises";
import path from "node:path";
import { keccak256, randomBytes } from "ethers";
import { kindName } from "@mythdao/contract-api";

/** A cipher, expressed the way the transports want it. */
export interface Cipher {
  seal(
    to: { account: string; kindId: string; pubkey: string },
    plaintext: Uint8Array,
  ): Promise<`0x${string}`>;
  open(ciphertext: `0x${string}`): Promise<Uint8Array>;
}

/**
 * Development cipher: no encryption.
 *
 * Exists so the CLI runs against Anvil with no key management. Loud about being
 * plaintext by design — see the note at the top of the file.
 */
export const passThroughCipher: Cipher = {
  async seal(_to, plaintext) {
    return `0x${Buffer.from(plaintext).toString("hex")}` as `0x${string}`;
  },
  async open(ciphertext) {
    return new Uint8Array(Buffer.from(ciphertext.slice(2), "hex"));
  },
};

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
  groups: Record<string, { transport: "ethereum" | "mls"; epoch: string }>;
  /** Wire batches this process posted, keyed `groupId:nonce` (on-chain). */
  posted: Record<string, { header: unknown; entries: unknown[] }>;
}

/** A fresh state for an account. */
export function emptyState(account: `0x${string}`): CliState {
  return {
    version: 1,
    account,
    kindName: kindName.std("ml-kem-768", "nist.fips.203"),
    pubkey: `0x${"00".repeat(1184)}`,
    secretKey: `0x${"00".repeat(2400)}`,
    groups: {},
    posted: {},
  };
}

/** Load state, or start fresh. Refuses a state file others can read. */
export async function loadState(file: string, account: `0x${string}`): Promise<CliState> {
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch {
    return emptyState(account);
  }

  const parsed = JSON.parse(raw) as CliState;
  if (parsed.version !== 1) {
    throw new Error(`unsupported state version ${parsed.version}; expected 1`);
  }
  if (parsed.account.toLowerCase() !== account.toLowerCase()) {
    throw new Error(`state file belongs to ${parsed.account}, not ${account}`);
  }

  const info = await stat(file);
  if ((info.mode & 0o077) !== 0) {
    throw new Error(
      `${file} is readable by other users (mode ${(info.mode & 0o777).toString(8)}). ` +
        `It holds key material: chmod 600 it first.`,
    );
  }
  return parsed;
}

/** Write state with restrictive permissions. */
export async function saveState(file: string, state: CliState): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
}

/** A new group id from the creator and a fresh nonce (plan §1). */
export function newGroupId(
  creator: `0x${string}`,
  nonce: Uint8Array = randomBytes(32),
): `0x${string}` {
  return keccak256(Buffer.concat([Buffer.from(creator.slice(2), "hex"), nonce])) as `0x${string}`;
}

/** One group's summary, for `list`. */
export function formatGroup(id: string, g: { transport: string; epoch: string }): string {
  return `${id}  ${g.transport.padEnd(9)} epoch ${g.epoch}`;
}

/** The note printed whenever plaintext mode is in play. */
export const PLAINTEXT_WARNING =
  "warning: cipher is 'pass-through' — messages are NOT encrypted and are readable on chain";
