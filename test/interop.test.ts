/**
 * Interop with a real server and the official `bw` CLI. Runs only when BW_INTEROP_SERVER is
 * set (CI starts a Vaultwarden container and installs @bitwarden/cli).
 */
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BitwardenClient, randomToken } from "../src/index.js";

const server = process.env.BW_INTEROP_SERVER;

describe.skipIf(!server)("interop with a server and the bw CLI", () => {
  const email = `t-${randomToken(8).toLowerCase()}@example.com`;
  const password = randomToken(20);
  const env: NodeJS.ProcessEnv = { ...process.env, BITWARDENCLI_APPDATA_DIR: mkdtempSync(join(tmpdir(), "bw-")), BW_PASSWORD: password };
  const bw = (...args: string[]) => execFileSync("bw", args, { env, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();

  it("items written by either side read back on the other", { timeout: 120_000 }, async () => {
    await BitwardenClient.register({ server: server!, email, password, iterations: 600_000 });
    const sdk = await BitwardenClient.login({ server: server!, email, password, device: { id: "7d1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b" } });

    await sdk.create({ name: "from-sdk", login: { username: "u", password: "p", uris: ["https://a.test"] }, fields: [{ name: "f", value: "v" }] });
    await sdk.setValue("from-sdk", "v2", "f");
    await sdk.createMany([{ name: "bulk-1", login: { password: "b1" } }, { name: "bulk-2", notes: "n2", type: "note" }]);

    bw("config", "server", server!);
    env.BW_SESSION = bw("login", email, "--passwordenv", "BW_PASSWORD", "--raw");
    expect(env.BW_SESSION.length).toBeGreaterThan(20);
    bw("sync");
    const item = JSON.parse(bw("get", "item", "from-sdk"));
    expect(item.login.username).toBe("u");
    expect(item.login.password).toBe("p");
    expect(item.login.uris[0].uri).toBe("https://a.test");
    expect(item.fields).toEqual([expect.objectContaining({ name: "f", value: "v2", type: 1 })]);
    expect(bw("get", "password", "bulk-1")).toBe("b1");
    expect(JSON.parse(bw("get", "item", "bulk-2")).notes).toBe("n2");

    const template = { type: 1, name: "from-cli", notes: "n", login: { username: "cu", password: "cp" }, fields: [{ name: "k", value: "kv", type: 1 }] };
    bw("create", "item", Buffer.from(JSON.stringify(template)).toString("base64"));
    const got = await sdk.get("from-cli");
    expect(got).toMatchObject({ name: "from-cli", notes: "n", login: { username: "cu", password: "cp" }, fields: [{ name: "k", value: "kv", type: "hidden" }] });

    await sdk.setValue("from-cli", "cp2");
    bw("sync");
    expect(bw("get", "password", "from-cli")).toBe("cp2");
    expect(JSON.parse(bw("get", "item", "from-cli")).fields[0].value).toBe("kv");
  });
});
