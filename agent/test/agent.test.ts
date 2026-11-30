import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { Item } from "@webfuse/bitwarden-sdk";
import { loadKeys, makePolicies, serve, type VaultKey } from "../src/agent.js";
import { fingerprint, parsePrivateKey, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512 } from "../src/keys.js";
import { handle, MSG, verifyHostSignature, type Conn } from "../src/protocol.js";
import { Reader, frame, str, u32, cat } from "../src/wire.js";

const dir = mkdtempSync(join(tmpdir(), "wsa-"));
function keygen(name: string, args: string[]) {
  execFileSync("ssh-keygen", ["-q", "-N", "", "-C", name, "-f", join(dir, name), ...args]);
  return { pem: readFileSync(join(dir, name), "utf8"), pub: readFileSync(join(dir, `${name}.pub`), "utf8").trim() };
}
const blobOf = (pub: string) => new Uint8Array(Buffer.from(pub.split(" ")[1]!, "base64"));

const KEYS = {
  ed25519: keygen("ed", ["-t", "ed25519"]),
  rsa: keygen("rsa", ["-t", "rsa", "-b", "2048"]),
  p256: keygen("p256", ["-t", "ecdsa", "-b", "256"]),
  p384: keygen("p384", ["-t", "ecdsa", "-b", "384"]),
  p521: keygen("p521", ["-t", "ecdsa", "-b", "521"]),
};

describe("OpenSSH private keys", () => {
  for (const [name, k] of Object.entries(KEYS)) {
    it(`parses and signs with ${name}`, () => {
      const key = parsePrivateKey(k.pem);
      expect(Buffer.from(key.blob)).toEqual(Buffer.from(blobOf(k.pub)));
      expect(key.comment).toBe(k.pub.split(" ")[2]);
      expect(key.fingerprint).toBe(execFileSync("ssh-keygen", ["-lf", join(dir, `${name === "ed25519" ? "ed" : name}.pub`)], { encoding: "utf8" }).split(" ")[1]);
      const data = new TextEncoder().encode("challenge");
      for (const flags of name === "rsa" ? [SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512] : [0]) {
        expect(verifyHostSignature(key.blob, key.sign(data, flags), data)).toBe(true);
        expect(verifyHostSignature(key.blob, key.sign(data, flags), new TextEncoder().encode("other"))).toBe(false);
      }
    });
  }

  it("refuses passphrase-protected and non-OpenSSH keys", () => {
    execFileSync("ssh-keygen", ["-q", "-N", "secret", "-t", "ed25519", "-f", join(dir, "locked")]);
    expect(() => parsePrivateKey(readFileSync(join(dir, "locked"), "utf8"))).toThrow(/passphrase/);
    expect(() => parsePrivateKey("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----")).toThrow(/OpenSSH/);
  });
});

// --- protocol ---------------------------------------------------------------------------

const item = (name: string, pem: string, fields: Record<string, string> = {}): Item => ({
  id: name,
  type: "ssh",
  name,
  ssh: { privateKey: pem, publicKey: "" },
  fields: Object.entries(fields).map(([n, v]) => ({ name: n, value: v, type: "text" as const })),
  favorite: false,
});

const host = parsePrivateKey(KEYS.p256.pem); // plays the server's host key
const other = parsePrivateKey(KEYS.p384.pem);

/** A session-bind extension message, signed by `by` (the host key normally). */
function bind(sessionId: Uint8Array, forwarding = false, by = host, claimed = host) {
  return cat(new Uint8Array([MSG.EXTENSION]), str("session-bind@openssh.com"), str(claimed.blob), str(sessionId), str(by.sign(sessionId, 0)), new Uint8Array([forwarding ? 1 : 0]));
}
const signReq = (blob: Uint8Array, sessionId: Uint8Array) =>
  cat(new Uint8Array([MSG.SIGN_REQUEST]), str(blob), str(cat(str(sessionId), new TextEncoder().encode("userauth…"))), u32(0));

async function setup(approved = true) {
  const vault = {
    getAll: async () => [
      item("personal", KEYS.ed25519.pem),
      item("deploy", KEYS.rsa.pem, { agent: "true", agent_hosts: `${host.fingerprint} SHA256:other` }),
      item("anyhost", KEYS.p521.pem, { agent: "yes" }),
      item("approve", KEYS.p384.pem, { agent: "true", confirm: "true" }),
      { ...item("broken", "nope"), ssh: { privateKey: "nope", publicKey: "" } },
      { id: "l", type: "login" as const, name: "login", fields: [], favorite: false },
    ],
  };
  const warnings: string[] = [];
  const keys: VaultKey[] = await loadKeys(vault, (m) => warnings.push(m));
  const log = join(mkdtempSync(join(tmpdir(), "log-")), "sign.log");
  const asked: string[] = [];
  const p = makePolicies(() => keys, { log }, async (socket, _req, e) => (asked.push(`${socket}:${e.name}`), approved));
  return { keys, warnings, p, log, asked };
}

describe("agent policies", () => {
  it("loads SSH items with their agent settings and skips broken ones", async () => {
    const { keys, warnings } = await setup();
    expect(keys.map((k) => [k.name, k.agent, k.hosts, k.confirm])).toEqual([
      ["personal", false, [], false],
      ["deploy", true, [host.fingerprint, "SHA256:other"], false],
      ["anyhost", true, [], false],
      ["approve", true, [], true],
    ]);
    expect(warnings).toEqual(['skipping SSH key "broken": not an OpenSSH private key']);
  });

  it("lists all keys on the personal socket and only agent keys on the agent socket", async () => {
    const { p } = await setup();
    const ids = async (policy: typeof p.personal) => {
      const r = new Reader((await handle(new Uint8Array([MSG.REQUEST_IDENTITIES]), { bindings: [] }, policy)).subarray(4));
      expect(r.byte()).toBe(MSG.IDENTITIES_ANSWER);
      const n = r.u32();
      return Array.from({ length: n }, () => (r.string(), r.text()));
    };
    expect(await ids(p.personal)).toEqual(["ed", "rsa", "p521", "p384"]);
    expect(await ids(p.agent)).toEqual(["rsa", "p521", "p384"]);
  });

  it("signs for allowed hosts only, after a verified session-bind", async () => {
    const { p, keys, log } = await setup();
    const deploy = keys.find((k) => k.name === "deploy")!.key;
    const sid = new Uint8Array(32).fill(7);
    const conn: Conn = { bindings: [] };
    const typeOf = (msg: Uint8Array) => msg[4];

    // No binding yet: a host-restricted key refuses.
    expect(typeOf(await handle(signReq(deploy.blob, sid), conn, p.agent))).toBe(MSG.FAILURE);
    // A binding not signed by the claimed host is rejected and not recorded.
    expect(typeOf(await handle(bind(sid, false, other, host), conn, p.agent))).toBe(MSG.FAILURE);
    expect(conn.bindings).toEqual([]);
    // A real binding to an allowed host: signs.
    expect(typeOf(await handle(bind(sid), conn, p.agent))).toBe(MSG.SUCCESS);
    const ok = await handle(signReq(deploy.blob, sid), conn, p.agent);
    expect(typeOf(ok)).toBe(MSG.SIGN_RESPONSE);
    // Bound to a host that is not allowed.
    const sid2 = new Uint8Array(32).fill(9);
    expect(typeOf(await handle(bind(sid2, false, other, other), conn, p.agent))).toBe(MSG.SUCCESS);
    expect(typeOf(await handle(signReq(deploy.blob, sid2), conn, p.agent))).toBe(MSG.FAILURE);
    // Forwarded session refused by default.
    const sid3 = new Uint8Array(32).fill(3);
    await handle(bind(sid3, true), conn, p.agent);
    expect(typeOf(await handle(signReq(deploy.blob, sid3), conn, p.agent))).toBe(MSG.FAILURE);
    // The personal key is not offered to agents at all.
    expect(typeOf(await handle(signReq(parsePrivateKey(KEYS.ed25519.pem).blob, sid), conn, p.agent))).toBe(MSG.FAILURE);

    const lines = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines.map((l) => [l.key, l.allowed, l.reason])).toEqual([
      ["deploy", false, "no verified host (session-bind) for a host-restricted key"],
      ["deploy", true, "ok"],
      ["deploy", false, "host not in agent_hosts"],
      ["deploy", false, "forwarded session"],
    ]);
  });

  it("asks for approval where configured and refuses when not approved", async () => {
    const { p, keys, asked } = await setup(false);
    const k = keys.find((x) => x.name === "approve")!.key;
    const msg = await handle(signReq(k.blob, new Uint8Array(4)), { bindings: [] }, p.agent);
    expect(msg[4]).toBe(MSG.FAILURE);
    expect(asked).toEqual(["agent:approve"]);
  });

  it("refuses unknown messages and key changes", async () => {
    const { p } = await setup();
    for (const t of [17, 18, 19, 22, 99]) expect((await handle(new Uint8Array([t]), { bindings: [] }, p.personal))[4]).toBe(MSG.FAILURE);
  });
});

describe.skipIf(process.platform === "win32")("with the real ssh-add and ssh-keygen", () => {
  it("lists keys and makes signatures ssh-keygen verifies", { timeout: 30_000 }, async () => {
    const { p } = await setup();
    const sock = join(mkdtempSync(join(tmpdir(), "sock-")), "agent.sock");
    const server = await serve(sock, p.personal);
    try {
      const env = { ...process.env, SSH_AUTH_SOCK: sock };
      // Async: the agent answers from this same process, so a sync spawn would deadlock.
      const run = (cmd: string, a: string[], input?: string) =>
        new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
          const c = spawn(cmd, a, { env, stdio: ["pipe", "pipe", "pipe"] });
          let stdout = "", stderr = "";
          c.stdout.on("data", (d) => (stdout += d));
          c.stderr.on("data", (d) => (stderr += d));
          c.on("close", (status) => resolve({ status, stdout, stderr }));
          c.stdin.end(input ?? "");
        });
      const list = await run("ssh-add", ["-L"]);
      expect(list.status, list.stderr).toBe(0);
      expect(list.stdout.trim().split("\n")).toHaveLength(4);

      writeFileSync(join(dir, "msg"), "hello");
      // Public keys alone, so ssh-keygen has to ask the agent (no private key file next to them).
      const pubs = mkdtempSync(join(tmpdir(), "pubs-"));
      for (const name of ["ed", "rsa", "p521"]) {
        writeFileSync(join(pubs, `${name}.pub`), readFileSync(join(dir, `${name}.pub`)));
        rmSync(join(dir, "msg.sig"), { force: true }); // ssh-keygen will not overwrite it
        const s = await run("ssh-keygen", ["-Y", "sign", "-n", "test", "-f", join(pubs, `${name}.pub`), join(dir, "msg")]);
        expect(s.status, s.stderr).toBe(0);
        const pub = readFileSync(join(dir, `${name}.pub`), "utf8").trim().split(" ");
        writeFileSync(join(dir, "allowed"), `me ${pub[0]} ${pub[1]}\n`);
        const v = await run("ssh-keygen", ["-Y", "verify", "-f", join(dir, "allowed"), "-I", "me", "-n", "test", "-s", join(dir, "msg.sig")], "hello");
        expect(v.status, v.stderr + v.stdout).toBe(0);
      }
    } finally {
      server.close();
    }
  });
});

void fingerprint;
void frame;
