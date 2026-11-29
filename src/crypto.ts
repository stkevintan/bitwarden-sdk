/**
 * Bitwarden client crypto on WebCrypto only (Workers, browsers, Node ≥ 20, Deno, Bun).
 *
 * - Symmetric keys are 64 bytes: 32 for AES-256-CBC, 32 for HMAC-SHA256.
 * - Encrypted strings ("EncString") are type 2: `2.<iv>|<ciphertext>|<mac>` (base64), with
 *   mac = HMAC-SHA256(macKey, iv || ciphertext).
 * - The master key is stretched with HKDF-Expand ("enc", "mac") into the 64-byte key that
 *   wraps the account's user key.
 */

export interface SymmetricKey {
  readonly enc: Uint8Array<ArrayBuffer>;
  readonly mac: Uint8Array<ArrayBuffer>;
}

const te = new TextEncoder();
const td = new TextDecoder();

export const utf8 = (s: string): Uint8Array<ArrayBuffer> => te.encode(s) as Uint8Array<ArrayBuffer>;
export const fromUtf8 = (b: Uint8Array): string => td.decode(b);

export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array<ArrayBuffer> {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** Split 64 bytes into a key; throws on any other length. */
export function symmetricKey(bytes: Uint8Array): SymmetricKey {
  if (bytes.length !== 64) throw new Error(`expected a 64-byte key, got ${bytes.length} bytes`);
  return { enc: new Uint8Array(bytes.slice(0, 32)), mac: new Uint8Array(bytes.slice(32, 64)) };
}

export const keyToBytes = (k: SymmetricKey): Uint8Array<ArrayBuffer> => concat(k.enc, k.mac);

export function randomKey(): SymmetricKey {
  return symmetricKey(crypto.getRandomValues(new Uint8Array(64)));
}

export async function hmacSha256(key: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
}

export async function pbkdf2Sha256(password: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, k, 256));
}

/** HKDF-Expand (RFC 5869, no extract step) of the master key into the key that wraps the user key. */
export async function stretchMasterKey(masterKey: Uint8Array<ArrayBuffer>): Promise<SymmetricKey> {
  const expand = (info: string) => hmacSha256(masterKey, concat(utf8(info), new Uint8Array([1])));
  return { enc: await expand("enc"), mac: await expand("mac") };
}

export async function encrypt(data: Uint8Array, key: SymmetricKey): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const k = await crypto.subtle.importKey("raw", key.enc, { name: "AES-CBC" }, false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, k, new Uint8Array(data)));
  const mac = await hmacSha256(key.mac, concat(iv, ct));
  return `2.${toBase64(iv)}|${toBase64(ct)}|${toBase64(mac)}`;
}

export const encryptString = (s: string, key: SymmetricKey): Promise<string> => encrypt(utf8(s), key);

export class DecryptionError extends Error {}

export async function decrypt(encString: string, key: SymmetricKey): Promise<Uint8Array<ArrayBuffer>> {
  const dot = encString.indexOf(".");
  const type = dot < 0 ? "" : encString.slice(0, dot);
  if (type !== "2") throw new DecryptionError(`unsupported EncString type ${JSON.stringify(type)} (only type 2 is supported)`);
  const [ivS, ctS, macS] = encString.slice(dot + 1).split("|");
  if (!ivS || !ctS || !macS) throw new DecryptionError("malformed EncString");
  const iv = fromBase64(ivS);
  const ct = fromBase64(ctS);
  if (!timingSafeEqual(await hmacSha256(key.mac, concat(iv, ct)), fromBase64(macS))) throw new DecryptionError("MAC mismatch (wrong key or tampered data)");
  const k = await crypto.subtle.importKey("raw", key.enc, { name: "AES-CBC" }, false, ["decrypt"]);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, k, ct));
}

export const decryptString = async (encString: string, key: SymmetricKey): Promise<string> => fromUtf8(await decrypt(encString, key));

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/** Uniformly random string of letters and digits (rejection sampling, no modulo bias). */
export function randomToken(length: number, alphabet = ALNUM): string {
  if (alphabet.length < 2 || alphabet.length > 256) throw new Error("alphabet must have 2–256 characters");
  const limit = 256 - (256 % alphabet.length);
  const out: string[] = [];
  while (out.length < length)
    for (const b of crypto.getRandomValues(new Uint8Array(Math.min(65536, Math.max(16, length * 2)))))
      if (b < limit && out.length < length) out.push(alphabet[b % alphabet.length]!);
  return out.join("");
}
