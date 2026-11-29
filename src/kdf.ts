import { pbkdf2Sha256, toBase64, utf8 } from "./crypto.js";

/** KDF settings as returned by `/identity/accounts/prelogin`. */
export type KdfParams =
  | { kdf: "pbkdf2"; iterations: number }
  | { kdf: "argon2id"; iterations: number; memoryMiB: number; parallelism: number };

/**
 * Argon2id implementation, supplied by the caller so the library has no dependencies.
 * Must return 32 raw bytes. Example with `hash-wasm`:
 *
 *   argon2id: (o) => argon2id({ ...o, memorySize: o.memoryKiB, hashLength: 32, outputType: "binary" })
 */
export type Argon2id = (o: {
  password: Uint8Array;
  salt: Uint8Array;
  iterations: number;
  memoryKiB: number;
  parallelism: number;
}) => Promise<Uint8Array>;

/** Map a prelogin response (camelCase or PascalCase) to KdfParams. */
export function parsePrelogin(r: Record<string, unknown>): KdfParams {
  const pick = (k: string) => (r[k] ?? r[k[0]!.toUpperCase() + k.slice(1)]) as number | null | undefined;
  const kdf = pick("kdf");
  const iterations = pick("kdfIterations");
  if (typeof iterations !== "number") throw new Error("prelogin response has no kdfIterations");
  if (kdf === 0 || kdf === undefined || kdf === null) return { kdf: "pbkdf2", iterations };
  if (kdf === 1) {
    const memoryMiB = pick("kdfMemory");
    const parallelism = pick("kdfParallelism");
    if (typeof memoryMiB !== "number" || typeof parallelism !== "number") throw new Error("prelogin response lacks Argon2 memory/parallelism");
    return { kdf: "argon2id", iterations, memoryMiB, parallelism };
  }
  throw new Error(`unsupported KDF type ${kdf}`);
}

/** The account's master key (32 bytes). The email is the salt (trimmed, lower case). */
export async function deriveMasterKey(password: string, email: string, params: KdfParams, argon2id?: Argon2id): Promise<Uint8Array<ArrayBuffer>> {
  const salt = email.trim().toLowerCase();
  if (params.kdf === "pbkdf2") return pbkdf2Sha256(utf8(password), utf8(salt), params.iterations);
  if (!argon2id) throw new Error("this account uses Argon2id: pass an `argon2id` implementation (e.g. from hash-wasm)");
  const out = await argon2id({
    password: utf8(password),
    // Bitwarden hashes the email to get a fixed-size Argon2 salt.
    salt: new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(salt))),
    iterations: params.iterations,
    memoryKiB: params.memoryMiB * 1024,
    parallelism: params.parallelism,
  });
  if (out.length !== 32) throw new Error(`argon2id must return 32 bytes, got ${out.length}`);
  return new Uint8Array(out);
}

/** The hash the server checks at login: PBKDF2-SHA256(masterKey, salt = password, 1 round), base64. */
export async function masterPasswordHash(masterKey: Uint8Array<ArrayBuffer>, password: string): Promise<string> {
  return toBase64(await pbkdf2Sha256(masterKey, utf8(password), 1));
}
