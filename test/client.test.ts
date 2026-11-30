import { describe, expect, it } from "vitest";
import {
  BitwardenClient,
  decrypt,
  decryptString,
  deriveMasterKey,
  encrypt,
  encryptString,
  keyToBytes,
  masterPasswordHash,
  randomKey,
  stretchMasterKey,
  symmetricKey,
  type SymmetricKey,
} from "../src/index.js";

const EMAIL = "bot@example.com";
const PASSWORD = "correct horse";
const ITER = 1000;

/** In-memory server implementing the endpoints the client uses. */
async function fakeServer() {
  const masterKey = await deriveMasterKey(PASSWORD, EMAIL, { kdf: "pbkdf2", iterations: ITER });
  const hash = await masterPasswordHash(masterKey, PASSWORD);
  const userKey = randomKey();
  const protectedKey = await encrypt(keyToBytes(userKey), await stretchMasterKey(masterKey));
  const ciphers = new Map<string, Record<string, unknown>>();
  const grants: string[] = [];
  let n = 0;
  let now = 0;

  const fetchImpl = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    if (url.pathname === "/identity/accounts/prelogin") return Response.json({ Kdf: 0, KdfIterations: ITER });
    if (url.pathname === "/identity/connect/token") {
      const p = new URLSearchParams(String(init!.body));
      grants.push(p.get("grant_type")!);
      if (p.get("grant_type") === "password" && p.get("password") === hash && p.get("username") === EMAIL && p.get("deviceIdentifier"))
        return Response.json({ access_token: `AT${++now}`, expires_in: 3600, refresh_token: "RT", Key: protectedKey });
      if (p.get("grant_type") === "refresh_token" && p.get("refresh_token") === "RT") return Response.json({ access_token: `AT${++now}`, expires_in: 3600 });
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    const auth = (init?.headers as Record<string, string>).authorization ?? "";
    if (!auth.startsWith("Bearer AT")) return new Response("", { status: 401 });
    if (url.pathname === "/api/sync") return Response.json({ Ciphers: [...ciphers.values()] });
    if (url.pathname === "/api/ciphers/import" && method === "POST") {
      const body = JSON.parse(String(init!.body)) as { ciphers: Record<string, unknown>[]; folders: unknown[] };
      if (!Array.isArray(body.folders)) return new Response("", { status: 400 });
      for (const c of body.ciphers) {
        const id = `c${++n}`;
        ciphers.set(id, { ...c, id, revisionDate: `r${n}`, deletedDate: null });
      }
      return new Response("");
    }
    if (url.pathname === "/api/ciphers" && method === "POST") {
      const id = `c${++n}`;
      ciphers.set(id, { ...JSON.parse(String(init!.body)), id, revisionDate: `r${n}`, deletedDate: null });
      return Response.json(ciphers.get(id));
    }
    const m = url.pathname.match(/^\/api\/ciphers\/([^/]+)(\/delete)?$/);
    if (m) {
      const old = ciphers.get(m[1]!);
      if (!old) return new Response("", { status: 404 });
      if (method === "DELETE") ciphers.delete(m[1]!);
      else if (m[2]) ciphers.set(m[1]!, { ...old, deletedDate: "now" });
      else {
        const body = JSON.parse(String(init!.body));
        if (body.lastKnownRevisionDate !== old.revisionDate) return new Response("", { status: 400 });
        ciphers.set(m[1]!, { ...old, ...body, id: m[1], revisionDate: `r${++n}` });
      }
      return new Response("");
    }
    return new Response("", { status: 404 });
  };
  return { fetchImpl: fetchImpl as typeof fetch, ciphers, grants, userKey };
}

const opts = (fetchImpl: typeof fetch) => ({ server: "https://vault.test/", device: { id: "0c6f0b1e-0000-4000-8000-000000000001" }, fetch: fetchImpl });

describe("BitwardenClient", () => {
  it("logs in with the password, unlocks the user key, and round-trips through exportKeys", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: "Bot@Example.com", password: PASSWORD });
    const keys = bw.exportKeys();
    expect(keys.email).toBe(EMAIL);
    expect(Buffer.from(keys.userKey, "base64")).toEqual(Buffer.from(keyToBytes(srv.userKey)));
    await expect(BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: "wrong" })).rejects.toThrow(/login failed \(400\)/);

    const again = BitwardenClient.fromKeys({ ...opts(srv.fetchImpl), keys });
    expect(await again.list()).toEqual([]);
  });

  it("creates, reads, updates and deletes items", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    const id = await bw.create({
      name: "github",
      notes: "n",
      login: { username: "me", password: "p1", uris: ["https://github.com"] },
      fields: [{ name: "token", value: "t1" }, { name: "env", value: "prod", type: "text" }],
    });
    const note = await bw.create({ type: "note", name: "memo", notes: "hello" });

    expect(await bw.get("github")).toEqual({
      id,
      type: "login",
      name: "github",
      notes: "n",
      login: { username: "me", password: "p1", totp: undefined, uris: ["https://github.com"] },
      fields: [
        { name: "token", value: "t1", type: "hidden" },
        { name: "env", value: "prod", type: "text" },
      ],
      folderId: undefined,
      favorite: false,
      revisionDate: "r1",
    });
    expect((await bw.get(note))?.notes).toBe("hello");

    await bw.update("github", { login: { password: "p2" } });
    const g = await bw.get(id);
    expect(g?.login).toMatchObject({ username: "me", password: "p2" });
    expect(g?.fields).toHaveLength(2);

    expect(await bw.list()).toEqual([
      { id, type: "login", name: "github", hasPassword: true, fieldNames: ["token", "env"], revisionDate: expect.any(String) },
      { id: note, type: "note", name: "memo", hasPassword: false, fieldNames: [], revisionDate: "r2" },
    ]);

    expect(await bw.delete("memo")).toBe(true);
    expect((await bw.list()).map((i) => i.name)).toEqual(["github"]);
    expect(await bw.delete("github", { permanent: true })).toBe(true);
    expect(srv.ciphers.has(id)).toBe(false);
    expect(await bw.delete("nope")).toBe(false);
    await expect(bw.update("nope", { notes: "x" })).rejects.toThrow(/no item/);
  });

  it("setValue creates or updates a password or a hidden field, leaving the rest untouched", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    expect(await bw.setValue("node", "pw1")).toMatchObject({ created: true });
    expect(await bw.setValue("node", "aes-256-gcm", "method")).toMatchObject({ created: false });
    expect(await bw.setValue("node", "chacha20", "method")).toMatchObject({ created: false });
    expect(await bw.setValue("solo", "v", "f")).toMatchObject({ created: true });
    const node = await bw.get("node");
    expect(node?.login?.password).toBe("pw1");
    expect(node?.fields).toEqual([{ name: "method", value: "chacha20", type: "hidden" }]);
    expect((await bw.get("solo"))?.fields).toEqual([{ name: "f", value: "v", type: "hidden" }]);
  });

  it("reads and updates items that carry their own key, as newer Bitwarden clients write them", async () => {
    const srv = await fakeServer();
    const itemKey = randomKey();
    const keep = { name: await encryptString("keep", itemKey), value: await encryptString("kept", itemKey), type: 0, linkedId: null };
    srv.ciphers.set("x", {
      id: "x",
      type: 1,
      key: await encrypt(keyToBytes(itemKey), srv.userKey),
      name: await encryptString("from-app", itemKey),
      login: { username: await encryptString("u", itemKey), password: null, uris: null },
      fields: [keep],
      revisionDate: "r0",
      deletedDate: null,
    });
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    await bw.setValue("from-app", "new");
    const raw = srv.ciphers.get("x") as { key: string; login: { password: string; username: string }; fields: unknown[] };
    const k: SymmetricKey = symmetricKey(await decrypt(raw.key, srv.userKey));
    expect(await decryptString(raw.login.password, k)).toBe("new");
    expect(await decryptString(raw.login.username, k)).toBe("u");
    expect(raw.fields).toEqual([keep]);
    expect((await bw.get("from-app"))?.fields).toEqual([{ name: "keep", value: "kept", type: "text" }]);
  });

  it("skips deleted, organization and unreadable items; refuses ambiguous names", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    await bw.create({ name: "a" });
    srv.ciphers.set("foreign", { id: "foreign", type: 1, name: await encryptString("b", randomKey()), deletedDate: null });
    srv.ciphers.set("org", { id: "org", type: 1, organizationId: "o", name: "2.x|y|z", deletedDate: null });
    expect((await bw.list()).map((i) => i.name)).toEqual(["a"]);
    await bw.create({ name: "a" });
    await expect(bw.get("a")).rejects.toThrow(/2 items are named "a"/);
  });

  it("refreshes an expired access token with the refresh token", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    (bw as unknown as { token: { until: number } }).token.until = 0;
    await bw.list();
    expect(srv.grants).toEqual(["password", "refresh_token"]);
  });

  it("register sends keys the server can later unlock with the password", async () => {
    let body: Record<string, unknown> = {};
    const fetchImpl = (async (_: RequestInfo | URL, init?: RequestInit) => {
      body = JSON.parse(String(init!.body));
      return new Response("{}");
    }) as typeof fetch;
    await BitwardenClient.register({ server: "https://vault.test", email: "New@Example.com", password: "pw", iterations: 1000, fetch: fetchImpl });
    expect(body).toMatchObject({ email: "new@example.com", kdf: 0, kdfIterations: 1000 });
    const mk = await deriveMasterKey("pw", "new@example.com", { kdf: "pbkdf2", iterations: 1000 });
    expect(body.masterPasswordHash).toBe(await masterPasswordHash(mk, "pw"));
    const userKey = symmetricKey(await decrypt(body.userSymmetricKey as string, await stretchMasterKey(mk)));
    const keys = body.userAsymmetricKeys as { publicKey: string; encryptedPrivateKey: string };
    const pkcs8 = await decrypt(keys.encryptedPrivateKey, userKey);
    await crypto.subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-1" }, false, ["decrypt"]);
    expect(keys.publicKey.length).toBeGreaterThan(300);
  });
});

describe("register fallback", () => {
  it("uses the verification-token flow when the direct endpoint is missing", async () => {
    const calls: { path: string; body: Record<string, unknown> }[] = [];
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      calls.push({ path, body: JSON.parse(String(init!.body)) });
      if (path === "/identity/accounts/register") return new Response("", { status: 404 });
      if (path.endsWith("/send-verification-email")) return Response.json("TOKEN");
      return new Response("", { status: 200 });
    }) as typeof fetch;
    await BitwardenClient.register({ server: "https://vault.test", email: "a@b.c", password: "pw", iterations: 1000, fetch: fetchImpl });
    expect(calls.map((c) => c.path)).toEqual([
      "/identity/accounts/register",
      "/identity/accounts/register/send-verification-email",
      "/identity/accounts/register/finish",
    ]);
    expect(calls[2]!.body).toMatchObject({ email: "a@b.c", emailVerificationToken: "TOKEN" });
    expect(calls[2]!.body).toHaveProperty("userAsymmetricKeys.encryptedPrivateKey");
  });

  it("explains when the server wants email verification", async () => {
    const fetchImpl = (async (input: RequestInfo | URL) =>
      new Response(null, { status: new URL(String(input)).pathname === "/identity/accounts/register" ? 404 : 204 })) as typeof fetch;
    await expect(BitwardenClient.register({ server: "https://v", email: "a@b.c", password: "pw", iterations: 1000, fetch: fetchImpl })).rejects.toThrow(/email verification/);
  });
});

describe("getAll", () => {
  it("decrypts the filtered items with one sync", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    await bw.create({ name: "node-a", login: { password: "ss://a" } });
    await bw.create({ name: "node-b", login: { password: "ss://b" } });
    await bw.create({ name: "other", login: { password: "x" } });
    let syncs = 0;
    const counting = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes("/api/sync")) syncs++;
      return srv.fetchImpl(input, init);
    }) as typeof fetch;
    const bw2 = BitwardenClient.fromKeys({ ...opts(counting), keys: bw.exportKeys() });
    const items = await bw2.getAll((n) => n.startsWith("node-"));
    expect(items.map((i) => [i.name, i.login?.password])).toEqual([["node-a", "ss://a"], ["node-b", "ss://b"]]);
    expect(syncs).toBe(1);
  });
});

describe("SSH-key items", () => {
  it("decrypts key material and keeps it untouched when a field changes", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    const k = srv.userKey;
    const sshKey = {
      privateKey: await encryptString("-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----\n", k),
      publicKey: await encryptString("ssh-ed25519 AAAA test", k),
      keyFingerprint: await encryptString("SHA256:abc", k),
    };
    srv.ciphers.set("s", { id: "s", type: 5, name: await encryptString("laptop", k), sshKey, fields: null, revisionDate: "r0", deletedDate: null });
    expect((await bw.list()).map((i) => [i.name, i.type])).toEqual([["laptop", "ssh"]]);
    const item = await bw.get("laptop");
    expect(item?.ssh).toEqual({ privateKey: expect.stringContaining("OPENSSH PRIVATE KEY"), publicKey: "ssh-ed25519 AAAA test", fingerprint: "SHA256:abc" });
    await bw.setValue("laptop", "true", "agent");
    expect(srv.ciphers.get("s")!.sshKey).toEqual(sshKey);
    expect((await bw.get("laptop"))?.fields).toEqual([{ name: "agent", value: "true", type: "hidden" }]);
    await expect(bw.setValue("laptop", "x")).rejects.toThrow(/only login items/);
  });
});

describe("createMany", () => {
  it("creates many items with one request", async () => {
    const srv = await fakeServer();
    const bw = await BitwardenClient.login({ ...opts(srv.fetchImpl), email: EMAIL, password: PASSWORD });
    let posts = 0;
    const counting = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if ((init?.method ?? "GET") === "POST" && String(input).includes("/api/ciphers")) posts++;
      return srv.fetchImpl(input, init);
    }) as typeof fetch;
    const bw2 = BitwardenClient.fromKeys({ ...opts(counting), keys: bw.exportKeys() });
    await bw2.createMany(Array.from({ length: 60 }, (_, i) => ({ name: `n${i}`, login: { password: `p${i}` } })));
    expect(posts).toBe(1);
    const items = await bw2.getAll();
    expect(items).toHaveLength(60);
    expect(items.find((i) => i.name === "n42")?.login?.password).toBe("p42");
    await bw2.createMany([]);
    expect(posts).toBe(1);
  });
});
