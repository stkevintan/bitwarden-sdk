/**
 * warden-ssh-agent: serves SSH keys from a Bitwarden-compatible vault on two sockets.
 *
 * - personal socket: every SSH-key item; optional confirmation per signature.
 * - agent socket (for AI agents and automation): only items with custom field `agent` = true.
 *   Per item, field `agent_hosts` (host-key fingerprints "SHA256:…", comma or space separated)
 *   limits which servers it signs for, checked through session-bind@openssh.com; `confirm` = true
 *   asks for approval each time. Forwarded sessions are refused unless `agent_forwarding` = true.
 *
 * Private keys stay in memory; every signature (allowed or not) is logged as one JSON line.
 */
import { spawn } from "node:child_process";
import { appendFileSync, chmodSync, existsSync, mkdirSync, unlinkSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { dirname } from "node:path";
import type { BitwardenClient, Item } from "@webfuse/bitwarden-sdk";
import { parsePrivateKey, type SshKey } from "./keys.js";
import { handle, type Binding, type Conn, type Policy, type SignRequest } from "./protocol.js";

export interface VaultKey {
  key: SshKey;
  name: string;
  agent: boolean;
  hosts: string[];
  confirm: boolean;
  forwarding: boolean;
}

const field = (i: Item, name: string) => i.fields.find((f) => f.name === name)?.value?.trim();
const yes = (v: string | undefined) => !!v && /^(1|true|yes|on)$/i.test(v);

/** SSH-key items of the vault, parsed. Items that fail to parse are reported and skipped. */
export async function loadKeys(vault: Pick<BitwardenClient, "getAll">, warn: (msg: string) => void = () => {}): Promise<VaultKey[]> {
  const out: VaultKey[] = [];
  for (const i of await vault.getAll()) {
    if (i.type !== "ssh" || !i.ssh) continue;
    try {
      const key = parsePrivateKey(i.ssh.privateKey);
      key.comment = key.comment || i.name;
      out.push({
        key,
        name: i.name,
        agent: yes(field(i, "agent")),
        hosts: (field(i, "agent_hosts") ?? "").split(/[\s,]+/).filter(Boolean),
        confirm: yes(field(i, "confirm")),
        forwarding: yes(field(i, "agent_forwarding")),
      });
    } catch (e) {
      warn(`skipping SSH key "${i.name}": ${(e as Error).message}`);
    }
  }
  return out;
}

export interface Options {
  /** Ask before every signature on the personal socket. */
  confirmAll?: boolean;
  /** Command that approves a signature (exit 0); gets WSA_SOCKET, WSA_KEY, WSA_HOST. */
  approveCmd?: string;
  /** JSON-lines log of signatures. */
  log?: string;
}

export type Approver = (socket: string, req: SignRequest, entry: VaultKey) => Promise<boolean>;

/** Default approval: the --approve-cmd command, else ssh-askpass in confirm mode. */
export function commandApprover(cmd: string | undefined): Approver {
  return (socket, req, entry) =>
    new Promise((resolve) => {
      const host = req.binding?.hostKeyFingerprint ?? "unknown host";
      const env = { ...process.env, WSA_SOCKET: socket, WSA_KEY: entry.name, WSA_HOST: host };
      const askpass = process.env.SSH_ASKPASS;
      const child = cmd
        ? spawn(cmd, { shell: true, env, stdio: "ignore" })
        : askpass
          ? spawn(askpass, [`Allow ${socket} use of SSH key "${entry.name}" for ${host}?`], { env: { ...env, SSH_ASKPASS_PROMPT: "confirm" }, stdio: "ignore" })
          : undefined;
      if (!child) return resolve(false); // nobody can approve: refuse
      const timer = setTimeout(() => {
        child.kill();
        resolve(false);
      }, 60_000);
      child.on("exit", (code) => {
        clearTimeout(timer);
        resolve(code === 0);
      });
      child.on("error", () => {
        clearTimeout(timer);
        resolve(false);
      });
    });
}

export function makePolicies(getKeys: () => VaultKey[], opts: Options, approve: Approver): { personal: Policy; agent: Policy } {
  const log = (socket: string, entry: VaultKey, b: Binding | undefined, allowed: boolean, reason: string) => {
    if (!opts.log) return;
    mkdirSync(dirname(opts.log), { recursive: true });
    appendFileSync(
      opts.log,
      JSON.stringify({ time: new Date().toISOString(), socket, key: entry.name, fingerprint: entry.key.fingerprint, host: b?.hostKeyFingerprint ?? null, forwarding: b?.forwarding ?? null, allowed, reason }) + "\n",
    );
  };
  const find = (k: SshKey) => getKeys().find((e) => e.key === k)!;

  const personal: Policy = {
    keys: () => getKeys().map((e) => e.key),
    async allow(req) {
      const entry = find(req.key);
      if ((opts.confirmAll || entry.confirm) && !(await approve("personal", req, entry))) {
        log("personal", entry, req.binding, false, "not approved");
        return false;
      }
      log("personal", entry, req.binding, true, "ok");
      return true;
    },
  };

  const agent: Policy = {
    keys: () => getKeys().filter((e) => e.agent).map((e) => e.key),
    async allow(req) {
      const entry = find(req.key);
      const refuse = (reason: string) => (log("agent", entry, req.binding, false, reason), false);
      if (!entry.agent) return refuse("key is not enabled for agents");
      if (entry.hosts.length) {
        if (!req.binding) return refuse("no verified host (session-bind) for a host-restricted key");
        if (!entry.hosts.includes(req.binding.hostKeyFingerprint)) return refuse("host not in agent_hosts");
      }
      if (req.binding?.forwarding && !entry.forwarding) return refuse("forwarded session");
      if (entry.confirm && !(await approve("agent", req, entry))) return refuse("not approved");
      log("agent", entry, req.binding, true, "ok");
      return true;
    },
  };
  return { personal, agent };
}

/** Serve the agent protocol on a unix socket path or Windows named pipe. */
export function serve(path: string, policy: Policy): Promise<Server> {
  const isPipe = path.startsWith("\\\\.\\pipe\\");
  if (!isPipe && existsSync(path)) unlinkSync(path);
  if (!isPipe) mkdirSync(dirname(path), { recursive: true });
  const server = createServer((sock: Socket) => {
    const conn: Conn = { bindings: [] };
    let buf = new Uint8Array(0);
    let busy = Promise.resolve();
    sock.on("data", (chunk: Buffer) => {
      const merged = new Uint8Array(buf.length + chunk.length);
      merged.set(buf);
      merged.set(chunk, buf.length);
      buf = merged;
      while (buf.length >= 4) {
        const len = new DataView(buf.buffer, buf.byteOffset).getUint32(0);
        if (len > 256 * 1024) return sock.destroy();
        if (buf.length < 4 + len) break;
        const body = buf.slice(4, 4 + len);
        buf = buf.slice(4 + len);
        // Answer in order, one request at a time.
        busy = busy.then(async () => {
          if (!sock.destroyed) sock.write(await handle(body, conn, policy));
        });
      }
    });
    sock.on("error", () => sock.destroy());
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, () => {
      if (!isPipe) chmodSync(path, 0o600);
      resolve(server);
    });
  });
}
