#!/usr/bin/env node
/**
 * warden-ssh-agent start --server URL --email EMAIL [--socket PATH] [--agent-socket PATH | --no-agent-socket]
 *                        [--confirm] [--approve-cmd CMD] [--log FILE] [--refresh MINUTES]
 *     Unlocks the vault (password from WARDEN_PASSWORD or a hidden prompt), serves its SSH keys,
 *     prints the SSH_AUTH_SOCK lines to use.
 * warden-ssh-agent hostkey HOST [PORT]
 *     Prints the host-key fingerprints of HOST, for the agent_hosts field.
 */
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";
import { BitwardenClient } from "@webfuse/bitwarden-sdk";
import { commandApprover, loadKeys, makePolicies, serve, type VaultKey } from "./agent.js";
import { fingerprint } from "./keys.js";

const args = process.argv.slice(2);
const opt = (name: string) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const flag = (name: string) => args.includes(name);
const win = platform() === "win32";
const stateDir = join(process.env.XDG_STATE_HOME ?? join(homedir(), ".local", "state"), "warden-ssh-agent");
const runDir = process.env.XDG_RUNTIME_DIR ?? join(homedir(), ".ssh");

async function password(): Promise<string> {
  if (process.env.WARDEN_PASSWORD) return process.env.WARDEN_PASSWORD;
  if (!process.stdin.isTTY) throw new Error("set WARDEN_PASSWORD or run in a terminal");
  process.stderr.write("Vault master password: ");
  process.stdin.setRawMode(true);
  let pw = "";
  for await (const chunk of process.stdin) {
    for (const ch of chunk.toString("utf8")) {
      if (ch === "\r" || ch === "\n") {
        process.stdin.setRawMode(false);
        process.stdin.pause();
        process.stderr.write("\n");
        return pw;
      }
      if (ch === "\u0003") process.exit(130);
      pw = ch === "\u007f" ? pw.slice(0, -1) : pw + ch;
    }
  }
  return pw;
}

function deviceId(): string {
  const f = join(stateDir, "device-id");
  if (existsSync(f)) return readFileSync(f, "utf8").trim();
  mkdirSync(stateDir, { recursive: true });
  const id = randomUUID();
  writeFileSync(f, id);
  return id;
}

async function start() {
  const server = opt("--server");
  const email = opt("--email");
  if (!server || !email) throw new Error("start needs --server URL --email EMAIL");
  const vault = await BitwardenClient.login({ server, email, password: await password(), device: { id: deviceId(), name: "warden-ssh-agent" } });

  let keys: VaultKey[] = await loadKeys(vault, (m) => console.error(m));
  const refresh = Number(opt("--refresh") ?? 5);
  setInterval(() => {
    loadKeys(vault, (m) => console.error(m)).then(
      (k) => (keys = k),
      (e) => console.error(`refresh failed, keeping ${keys.length} key(s): ${(e as Error).message}`),
    );
  }, refresh * 60_000).unref?.();

  const options = { confirmAll: flag("--confirm"), approveCmd: opt("--approve-cmd"), log: opt("--log") ?? join(stateDir, "sign.log") };
  const { personal, agent } = makePolicies(() => keys, options, commandApprover(options.approveCmd));
  const personalPath = opt("--socket") ?? (win ? "\\\\.\\pipe\\warden-ssh-agent" : join(runDir, "warden-ssh-agent.sock"));
  const agentPath = flag("--no-agent-socket") ? undefined : (opt("--agent-socket") ?? (win ? "\\\\.\\pipe\\warden-ssh-agent-agents" : join(runDir, "warden-ssh-agent-agents.sock")));
  await serve(personalPath, personal);
  if (agentPath) await serve(agentPath, agent);

  console.error(`${keys.length} SSH key(s), ${keys.filter((k) => k.agent).length} enabled for agents; log: ${options.log}`);
  console.log(`SSH_AUTH_SOCK=${personalPath}; export SSH_AUTH_SOCK;`);
  if (agentPath) console.log(`# for AI agents and automation: SSH_AUTH_SOCK=${agentPath}`);
}

function hostkey() {
  const host = args[1];
  if (!host) throw new Error("hostkey needs HOST [PORT]");
  const out = execFileSync("ssh-keyscan", ["-p", args[2] ?? "22", host], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  for (const line of out.split("\n")) {
    const [, type, b64] = line.trim().split(/\s+/);
    if (type && b64) console.log(`${fingerprint(new Uint8Array(Buffer.from(b64, "base64")))}  ${type}  ${host}`);
  }
}

(async () => {
  if (args[0] === "start") return start();
  if (args[0] === "hostkey") return hostkey();
  console.error("usage: warden-ssh-agent start --server URL --email EMAIL [options] | hostkey HOST [PORT]");
  process.exit(2);
})().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
