import { createHmac, pbkdf2Sync } from "node:crypto";
import { argon2id } from "hash-wasm";
import { describe, expect, it } from "vitest";
import {
  decryptString,
  deriveMasterKey,
  encryptString,
  masterPasswordHash,
  parsePrelogin,
  randomKey,
  randomToken,
  stretchMasterKey,
  toBase64,
  fromBase64,
} from "../src/index.js";

describe("KDF", () => {
  it("PBKDF2 master key, login hash and stretch match Node's primitives", async () => {
    const mk = await deriveMasterKey("hunter2", " Bot@Example.com ", { kdf: "pbkdf2", iterations: 1000 });
    expect(Buffer.from(mk)).toEqual(pbkdf2Sync("hunter2", "bot@example.com", 1000, 32, "sha256"));
    expect(await masterPasswordHash(mk, "hunter2")).toBe(pbkdf2Sync(Buffer.from(mk), "hunter2", 1, 32, "sha256").toString("base64"));
    const s = await stretchMasterKey(mk);
    const expand = (info: string) => createHmac("sha256", Buffer.from(mk)).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest();
    expect(Buffer.from(s.enc)).toEqual(expand("enc"));
    expect(Buffer.from(s.mac)).toEqual(expand("mac"));
  });

  it("Argon2id uses SHA-256(email) as salt via the supplied implementation", async () => {
    const params = { kdf: "argon2id" as const, iterations: 2, memoryMiB: 1, parallelism: 1 };
    await expect(deriveMasterKey("pw", "a@b.c", params)).rejects.toThrow(/argon2id/);
    const impl = (o: { password: Uint8Array; salt: Uint8Array; iterations: number; memoryKiB: number; parallelism: number }) =>
      argon2id({ password: o.password, salt: o.salt, iterations: o.iterations, memorySize: o.memoryKiB, parallelism: o.parallelism, hashLength: 32, outputType: "binary" });
    const mk = await deriveMasterKey("pw", "A@B.c", params, impl);
    const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("a@b.c")));
    const expected = await argon2id({ password: "pw", salt, iterations: 2, memorySize: 1024, parallelism: 1, hashLength: 32, outputType: "binary" });
    expect(Buffer.from(mk)).toEqual(Buffer.from(expected));
  });

  it("parses prelogin responses in either casing", () => {
    expect(parsePrelogin({ kdf: 0, kdfIterations: 600000 })).toEqual({ kdf: "pbkdf2", iterations: 600000 });
    expect(parsePrelogin({ Kdf: 1, KdfIterations: 3, KdfMemory: 64, KdfParallelism: 4 })).toEqual({ kdf: "argon2id", iterations: 3, memoryMiB: 64, parallelism: 4 });
    expect(() => parsePrelogin({ kdf: 7, kdfIterations: 1 })).toThrow(/unsupported/);
  });
});

describe("EncString", () => {
  it("round-trips and rejects tampering, wrong keys and other types", async () => {
    const k = randomKey();
    const enc = await encryptString("päss✓", k);
    expect(enc).toMatch(/^2\.[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]+$/);
    expect(await decryptString(enc, k)).toBe("päss✓");
    const [iv, ct, mac] = enc.slice(2).split("|");
    const flipped = Buffer.from(ct!, "base64");
    flipped[0]! ^= 1;
    await expect(decryptString(`2.${iv}|${flipped.toString("base64")}|${mac}`, k)).rejects.toThrow(/MAC/);
    await expect(decryptString(enc, randomKey())).rejects.toThrow(/MAC/);
    await expect(decryptString("0.abc", k)).rejects.toThrow(/unsupported/);
    await expect(decryptString("2.abc", k)).rejects.toThrow(/malformed/);
  });

  it("base64 handles large inputs", () => {
    const big = new Uint8Array(100_000).map((_, i) => (i * 7919) % 256);
    expect(fromBase64(toBase64(big))).toEqual(big);
  });

  it("random tokens are alphanumeric and distinct", () => {
    const t = randomToken(40);
    expect(t).toMatch(/^[A-Za-z0-9]{40}$/);
    expect(randomToken(40)).not.toBe(t);
    expect(randomToken(10, "ab")).toMatch(/^[ab]{10}$/);
  });
});
