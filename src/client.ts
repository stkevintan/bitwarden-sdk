import {
  DecryptionError,
  decrypt,
  decryptString,
  encrypt,
  encryptString,
  fromBase64,
  keyToBytes,
  randomKey,
  stretchMasterKey,
  symmetricKey,
  toBase64,
  type SymmetricKey,
} from "./crypto.js";
import { deriveMasterKey, masterPasswordHash, parsePrelogin, type Argon2id, type KdfParams } from "./kdf.js";

/** How this client presents itself to the server (it appears in the account's device list). */
export interface Device {
  /** Stable UUID; reuse it so the device list does not grow. */
  id: string;
  name?: string;
  /** Bitwarden DeviceType; default 14 (UnknownBrowser). */
  type?: number;
}

export interface ClientOptions {
  /** Server base URL, e.g. https://vault.example.com */
  server: string;
  device: Device;
  fetch?: typeof fetch;
  /** OAuth client id sent at login; default "web". */
  clientId?: string;
}

/** What `exportKeys()` gives and `fromKeys()` takes: enough to log in and decrypt without the KDF. */
export interface ExportedKeys {
  email: string;
  /** Base64 master-password hash (logs in; cannot decrypt). */
  loginHash: string;
  /** Base64 64-byte user key (decrypts; cannot log in). */
  userKey: string;
}

export type FieldType = "text" | "hidden" | "boolean";

export interface Field {
  name: string;
  value: string;
  type: FieldType;
}

export type ItemType = "login" | "note" | "ssh";

export interface Item {
  id: string;
  type: ItemType;
  name: string;
  notes?: string;
  login?: { username?: string; password?: string; uris?: string[]; totp?: string };
  /** SSH-key items: OpenSSH private key (PEM), public key line, fingerprint. */
  ssh?: { privateKey: string; publicKey: string; fingerprint?: string };
  fields: Field[];
  folderId?: string;
  favorite: boolean;
  revisionDate?: string;
}

/** List entry: names only, no values decrypted. */
export interface ItemSummary {
  id: string;
  type: ItemType;
  name: string;
  hasPassword: boolean;
  fieldNames: string[];
  revisionDate?: string;
}

export interface NewItem {
  type?: "login" | "note";
  name: string;
  notes?: string;
  login?: { username?: string; password?: string; uris?: string[]; totp?: string };
  fields?: (Omit<Field, "type"> & { type?: FieldType })[];
  folderId?: string;
  favorite?: boolean;
}

/** Replace the given parts; parts left out stay as they are (still encrypted, untouched). */
export type ItemPatch = Partial<Omit<NewItem, "type">>;

export class BitwardenError extends Error {
  constructor(
    message: string,
    public readonly status?: number,
  ) {
    super(message);
  }
}

// ---- wire format -----------------------------------------------------------------------

interface WireField {
  name: string | null;
  value: string | null;
  type: number;
  linkedId?: number | null;
}
interface WireCipher {
  id: string;
  type: number;
  name: string;
  notes?: string | null;
  key?: string | null;
  organizationId?: string | null;
  folderId?: string | null;
  favorite?: boolean;
  reprompt?: number;
  login?: { username?: string | null; password?: string | null; totp?: string | null; uris?: { uri?: string | null; match?: number | null }[] | null; [k: string]: unknown } | null;
  secureNote?: { type: number } | null;
  sshKey?: { privateKey?: string | null; publicKey?: string | null; keyFingerprint?: string | null } | null;
  fields?: WireField[] | null;
  revisionDate?: string;
  deletedDate?: string | null;
  [k: string]: unknown;
}

const FIELD_TYPES: FieldType[] = ["text", "hidden", "boolean"];
const TYPE_NUM = { login: 1, note: 2 } as const;
const typeName = (n: number): ItemType => (n === 1 ? "login" : n === 5 ? "ssh" : "note");

/** Some servers answer in PascalCase; normalise keys to camelCase, recursively. */
function camel(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(camel);
  if (v && typeof v === "object")
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k[0]!.toLowerCase() + k.slice(1), camel(x)]));
  return v;
}

/** The server's own error text (never contains vault plaintext), shortened. */
async function serverMessage(r: Response): Promise<string> {
  try {
    const t = await r.text();
    try {
      const j = camel(JSON.parse(t)) as { message?: string; errorModel?: { message?: string }; error_description?: string; error?: string };
      const m = j.errorModel?.message ?? j.message ?? j.error_description ?? (typeof j.error === "string" ? j.error : undefined);
      if (m) return `: ${m.slice(0, 200)}`;
    } catch {
      // not JSON
    }
    return t ? `: ${t.slice(0, 200)}` : "";
  } catch {
    return "";
  }
}

const optional = async (s: string | null | undefined, key: SymmetricKey) => (s ? decryptString(s, key) : undefined);
const encOpt = async (s: string | undefined, key: SymmetricKey) => (s === undefined || s === "" ? null : encryptString(s, key));

// ---- client ------------------------------------------------------------------------------

/**
 * A small client for Bitwarden-compatible servers (Bitwarden, Vaultwarden, Warden): log in,
 * list, read, create, update and delete personal-vault items. All encryption happens here;
 * the server only sees ciphertext. Organizations, attachments and Sends are not supported.
 */
export class BitwardenClient {
  private token?: { access: string; refresh?: string; until: number };
  private readonly http: typeof fetch;

  private constructor(
    private readonly opts: ClientOptions,
    private readonly email: string,
    private readonly loginHash: string,
    private readonly userKey: SymmetricKey,
  ) {
    this.http = opts.fetch ?? ((input, init) => fetch(input, init));
  }

  private get base() {
    return this.opts.server.replace(/\/+$/, "");
  }

  /** Fetch the account's KDF settings. */
  static async prelogin(server: string, email: string, fetchImpl: typeof fetch = fetch): Promise<KdfParams> {
    const r = await fetchImpl(`${server.replace(/\/+$/, "")}/identity/accounts/prelogin`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ email: email.trim().toLowerCase() }),
    });
    if (!r.ok) throw new BitwardenError(`prelogin failed (${r.status})`, r.status);
    return parsePrelogin((await r.json()) as Record<string, unknown>);
  }

  /**
   * Log in with the master password: runs the KDF (slow by design: ~0.3–1 s for PBKDF2 at
   * 600k rounds), then unlocks the user key. Use `exportKeys()` + `fromKeys()` where the KDF
   * is too expensive (e.g. Cloudflare Workers).
   */
  static async login(opts: ClientOptions & { email: string; password: string; argon2id?: Argon2id }): Promise<BitwardenClient> {
    const http = opts.fetch ?? fetch;
    const email = opts.email.trim().toLowerCase();
    const params = await BitwardenClient.prelogin(opts.server, email, http);
    const masterKey = await deriveMasterKey(opts.password, email, params, opts.argon2id);
    const hash = await masterPasswordHash(masterKey, opts.password);
    const tmp = new BitwardenClient(opts, email, hash, randomKey());
    const tok = await tmp.passwordGrant();
    const protectedKey = (tok.key ?? tok.Key) as string | undefined;
    if (!protectedKey) throw new BitwardenError("login response has no protected user key");
    const userKey = symmetricKey(await decrypt(protectedKey, await stretchMasterKey(masterKey)));
    const client = new BitwardenClient(opts, email, hash, userKey);
    client.token = tmp.token;
    return client;
  }

  /** Recreate a client from `exportKeys()` output without running the KDF. */
  static fromKeys(opts: ClientOptions & { keys: ExportedKeys }): BitwardenClient {
    return new BitwardenClient(opts, opts.keys.email.trim().toLowerCase(), opts.keys.loginHash, symmetricKey(fromBase64(opts.keys.userKey)));
  }

  /** Secrets equivalent to the master password for this vault: store them as such. */
  exportKeys(): ExportedKeys {
    return { email: this.email, loginHash: this.loginHash, userKey: toBase64(keyToBytes(this.userKey)) };
  }

  /**
   * Create an account (PBKDF2, a fresh user key and RSA key pair). The server must allow
   * sign-ups for this email. Returns nothing; log in afterwards.
   */
  static async register(opts: { server: string; email: string; password: string; name?: string; iterations?: number; fetch?: typeof fetch }): Promise<void> {
    const http = opts.fetch ?? fetch;
    const email = opts.email.trim().toLowerCase();
    const iterations = opts.iterations ?? 600_000;
    const masterKey = await deriveMasterKey(opts.password, email, { kdf: "pbkdf2", iterations });
    const userKey = randomKey();
    const protectedKey = await encrypt(keyToBytes(userKey), await stretchMasterKey(masterKey));
    const pair = (await crypto.subtle.generateKey(
      { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-1" },
      true,
      ["encrypt", "decrypt"],
    )) as CryptoKeyPair;
    const publicKey = toBase64(new Uint8Array((await crypto.subtle.exportKey("spki", pair.publicKey)) as ArrayBuffer));
    const encryptedPrivateKey = await encrypt(new Uint8Array((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer), userKey);
    const body = {
      email,
      name: opts.name ?? email,
      masterPasswordHash: await masterPasswordHash(masterKey, opts.password),
      masterPasswordHint: null,
      userSymmetricKey: protectedKey,
      userAsymmetricKeys: { publicKey, encryptedPrivateKey },
      kdf: 0,
      kdfIterations: iterations,
    };
    const base = opts.server.replace(/\/+$/, "");
    const post = (path: string, b: unknown) => http(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) });
    let r = await post("/identity/accounts/register", body);
    if (r.status === 404 || r.status === 405) {
      // Current Bitwarden/Vaultwarden flow: ask for a verification token, then finish. When the
      // server does not require email verification it returns the token directly.
      const v = await http(`${base}/identity/accounts/register/send-verification-email`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ email, name: body.name, receiveMarketingEmails: false }),
      });
      const text = v.ok ? await v.text() : "";
      if (!v.ok || !text) throw new BitwardenError(`register failed (${v.status}): the server requires email verification or refuses sign-ups`, v.status || 400);
      let token = text;
      try {
        token = JSON.parse(text) as string;
      } catch {
        // plain-text token
      }
      r = await post("/identity/accounts/register/finish", { ...body, emailVerificationToken: token });
    }
    if (!r.ok) throw new BitwardenError(`register failed (${r.status}): ${(await r.text()).slice(0, 200)}`, r.status);
  }

  // ---- auth --------------------------------------------------------------------------

  private async tokenRequest(params: Record<string, string>): Promise<Record<string, unknown>> {
    const r = await this.http(`${this.base}/identity/connect/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: new URLSearchParams(params),
    });
    if (!r.ok) throw new BitwardenError(`login failed (${r.status})`, r.status);
    const j = (await r.json()) as Record<string, unknown>;
    this.token = {
      access: j.access_token as string,
      refresh: (j.refresh_token as string | undefined) ?? this.token?.refresh,
      until: Date.now() + (((j.expires_in as number) ?? 3600) - 60) * 1000,
    };
    return j;
  }

  private passwordGrant() {
    const d = this.opts.device;
    return this.tokenRequest({
      grant_type: "password",
      username: this.email,
      password: this.loginHash,
      scope: "api offline_access",
      client_id: this.opts.clientId ?? "web",
      deviceType: String(d.type ?? 14),
      deviceIdentifier: d.id,
      deviceName: d.name ?? "bitwarden-sdk",
    });
  }

  private async accessToken(): Promise<string> {
    if (this.token && this.token.until > Date.now()) return this.token.access;
    if (this.token?.refresh) {
      try {
        await this.tokenRequest({ grant_type: "refresh_token", client_id: this.opts.clientId ?? "web", refresh_token: this.token.refresh });
        return this.token.access;
      } catch {
        // Fall back to a fresh login.
      }
    }
    await this.passwordGrant();
    return this.token!.access;
  }

  /** The account id (the access token's `sub`), sent as `encryptedFor` as current clients do. */
  private async userId(): Promise<string | undefined> {
    const token = await this.accessToken();
    try {
      const part = token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/");
      return (JSON.parse(atob(part + "=".repeat((4 - (part.length % 4)) % 4))) as { sub?: string }).sub;
    } catch {
      return undefined;
    }
  }

  private async api<T>(method: string, path: string, body?: unknown): Promise<T> {
    const r = await this.http(`${this.base}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${await this.accessToken()}`,
        accept: "application/json",
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!r.ok) throw new BitwardenError(`${method} ${path.split("?")[0]} failed (${r.status})${await serverMessage(r)}`, r.status);
    const text = await r.text();
    return (text ? camel(JSON.parse(text)) : undefined) as T;
  }

  // ---- items -------------------------------------------------------------------------

  private async wire(): Promise<WireCipher[]> {
    const s = await this.api<{ ciphers?: WireCipher[] }>("GET", "/api/sync?excludeDomains=true");
    return (s.ciphers ?? []).filter((c) => !c.deletedDate && !c.organizationId && (c.type === 1 || c.type === 2 || c.type === 5));
  }

  /** The key an item is encrypted with: its own key (newer clients) or the user key. */
  private async itemKey(c: WireCipher): Promise<SymmetricKey> {
    return c.key ? symmetricKey(await decrypt(c.key, this.userKey)) : this.userKey;
  }

  private async withNames(): Promise<{ c: WireCipher; key: SymmetricKey; name: string }[]> {
    const out = [];
    for (const c of await this.wire()) {
      try {
        const key = await this.itemKey(c);
        out.push({ c, key, name: await decryptString(c.name, key) });
      } catch (e) {
        if (!(e instanceof DecryptionError)) throw e;
        // Not readable with this account's keys: skip.
      }
    }
    return out;
  }

  /** All items, names and field names only; no values are decrypted. */
  async list(): Promise<ItemSummary[]> {
    const out: ItemSummary[] = [];
    for (const { c, key, name } of await this.withNames()) {
      const fieldNames: string[] = [];
      for (const f of c.fields ?? []) if (f.name) fieldNames.push(await decryptString(f.name, key));
      out.push({ id: c.id, type: typeName(c.type), name, hasPassword: !!c.login?.password, fieldNames, revisionDate: c.revisionDate });
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  private async find(nameOrId: string) {
    const all = await this.withNames();
    const byId = all.find((x) => x.c.id === nameOrId);
    if (byId) return byId;
    const hits = all.filter((x) => x.name === nameOrId);
    if (hits.length > 1) throw new BitwardenError(`${hits.length} items are named "${nameOrId}"; use the id`, 409);
    return hits[0];
  }

  /** One item, fully decrypted, by id or unique name. */
  async get(nameOrId: string): Promise<Item | undefined> {
    const hit = await this.find(nameOrId);
    return hit ? this.decryptItem(hit) : undefined;
  }

  /**
   * Many items, fully decrypted, with a single sync. `filter` sees each name first, so items
   * that are not wanted are never decrypted beyond their name.
   */
  async getAll(filter: (name: string) => boolean = () => true): Promise<Item[]> {
    const out: Item[] = [];
    for (const hit of await this.withNames()) if (filter(hit.name)) out.push(await this.decryptItem(hit));
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  private async decryptItem({ c, key, name }: { c: WireCipher; key: SymmetricKey; name: string }): Promise<Item> {
    const fields: Field[] = [];
    for (const f of c.fields ?? [])
      fields.push({ name: (await optional(f.name, key)) ?? "", value: (await optional(f.value, key)) ?? "", type: FIELD_TYPES[f.type] ?? "text" });
    const uris: string[] = [];
    for (const u of c.login?.uris ?? []) if (u.uri) uris.push(await decryptString(u.uri, key));
    return {
      id: c.id,
      type: typeName(c.type),
      name,
      notes: await optional(c.notes, key),
      login:
        c.type === 1
          ? { username: await optional(c.login?.username, key), password: await optional(c.login?.password, key), totp: await optional(c.login?.totp, key), uris }
          : undefined,
      ssh:
        c.type === 5 && c.sshKey?.privateKey
          ? {
              privateKey: await decryptString(c.sshKey.privateKey, key),
              publicKey: (await optional(c.sshKey.publicKey, key)) ?? "",
              fingerprint: await optional(c.sshKey.keyFingerprint, key),
            }
          : undefined,
      fields,
      folderId: c.folderId ?? undefined,
      favorite: !!c.favorite,
      revisionDate: c.revisionDate,
    };
  }

  private async encFields(fields: NewItem["fields"], key: SymmetricKey): Promise<WireField[] | null> {
    if (!fields?.length) return null;
    return Promise.all(
      fields.map(async (f) => ({ name: await encryptString(f.name, key), value: await encryptString(f.value, key), type: FIELD_TYPES.indexOf(f.type ?? "hidden"), linkedId: null })),
    );
  }

  private async encLogin(l: NonNullable<NewItem["login"]>, key: SymmetricKey) {
    return {
      username: await encOpt(l.username, key),
      password: await encOpt(l.password, key),
      totp: await encOpt(l.totp, key),
      uris: l.uris?.length ? await Promise.all(l.uris.map(async (u) => ({ uri: await encryptString(u, key), match: null }))) : null,
    };
  }

  private async encryptNew(item: NewItem, encryptedFor: string | undefined) {
    const key = this.userKey;
    const type = item.type ?? "login";
    return {
      type: TYPE_NUM[type],
      name: await encryptString(item.name, key),
      notes: await encOpt(item.notes, key),
      favorite: item.favorite ?? false,
      folderId: item.folderId ?? null,
      organizationId: null,
      encryptedFor,
      reprompt: 0,
      login: type === "login" ? await this.encLogin(item.login ?? {}, key) : undefined,
      secureNote: type === "note" ? { type: 0 } : undefined,
      fields: await this.encFields(item.fields, key),
    };
  }

  /** Create an item (encrypted with the user key). Returns its id. */
  async create(item: NewItem): Promise<string> {
    const body = await this.encryptNew(item, await this.userId());
    return (await this.api<WireCipher>("POST", "/api/ciphers", body)).id;
  }

  /**
   * Create many items in one request (the server's import endpoint), e.g. where each request
   * is limited in sub-requests (Cloudflare Workers). All or nothing on the server side;
   * ids are not returned — list or get by name afterwards.
   */
  async createMany(items: NewItem[]): Promise<void> {
    if (!items.length) return;
    const encryptedFor = await this.userId();
    const ciphers = [];
    for (const item of items) {
      const c = await this.encryptNew(item, encryptedFor);
      delete (c as { folderId?: unknown }).folderId; // import assigns folders by folderRelationships
      ciphers.push(c);
    }
    await this.api("POST", "/api/ciphers/import", { ciphers, folders: [], folderRelationships: [] });
  }

  /** Replace the parts given in `patch`; everything else is sent back untouched. */
  async update(nameOrId: string, patch: ItemPatch): Promise<void> {
    const hit = await this.find(nameOrId);
    if (!hit) throw new BitwardenError(`no item "${nameOrId}"`, 404);
    const { c, key } = hit;
    const next: WireCipher = { ...c };
    if (patch.name !== undefined) next.name = await encryptString(patch.name, key);
    if (patch.notes !== undefined) next.notes = await encOpt(patch.notes, key);
    if (patch.favorite !== undefined) next.favorite = patch.favorite;
    if (patch.folderId !== undefined) next.folderId = patch.folderId || null;
    if (patch.fields !== undefined) next.fields = await this.encFields(patch.fields, key);
    if (patch.login !== undefined) {
      if (c.type !== 1) throw new BitwardenError("only login items have login fields", 400);
      const l = { ...(c.login ?? {}) };
      if ("username" in patch.login) l.username = await encOpt(patch.login.username, key);
      if ("password" in patch.login) l.password = await encOpt(patch.login.password, key);
      if ("totp" in patch.login) l.totp = await encOpt(patch.login.totp, key);
      if ("uris" in patch.login) l.uris = (await this.encLogin({ uris: patch.login.uris }, key)).uris;
      next.login = l;
    }
    await this.api("PUT", `/api/ciphers/${c.id}`, {
      type: next.type,
      name: next.name,
      notes: next.notes ?? null,
      favorite: next.favorite ?? false,
      folderId: next.folderId ?? null,
      organizationId: null,
      encryptedFor: await this.userId(),
      reprompt: next.reprompt ?? 0,
      key: next.key ?? null,
      login: next.type === 1 ? next.login : undefined,
      secureNote: next.type === 2 ? (next.secureNote ?? { type: 0 }) : undefined,
      sshKey: next.type === 5 ? next.sshKey : undefined,
      fields: next.fields?.length ? next.fields : null,
      lastKnownRevisionDate: c.revisionDate,
    });
  }

  /**
   * Set one value: a login's password (no `field`) or a custom field (added as hidden if
   * missing). Creates a login item named `name` when there is none. Other values stay as they are.
   */
  async setValue(name: string, value: string, field?: string): Promise<{ id: string; created: boolean }> {
    const hit = await this.find(name);
    if (!hit) {
      const id = await this.create(field ? { name, fields: [{ name: field, value, type: "hidden" }] } : { name, login: { password: value } });
      return { id, created: true };
    }
    if (!field) {
      await this.update(hit.c.id, { login: { password: value } });
      return { id: hit.c.id, created: false };
    }
    const { c, key } = hit;
    const fields = [...(c.fields ?? [])].map((f) => ({ ...f }));
    let found = false;
    for (const f of fields)
      if (f.name && (await decryptString(f.name, key)) === field) {
        f.value = await encryptString(value, key);
        found = true;
      }
    if (!found) fields.push({ name: await encryptString(field, key), value: await encryptString(value, key), type: 1, linkedId: null });
    // Fields are already encrypted: send them through as-is.
    await this.api("PUT", `/api/ciphers/${c.id}`, {
      type: c.type,
      name: c.name,
      notes: c.notes ?? null,
      favorite: c.favorite ?? false,
      folderId: c.folderId ?? null,
      organizationId: null,
      encryptedFor: await this.userId(),
      reprompt: c.reprompt ?? 0,
      key: c.key ?? null,
      login: c.type === 1 ? c.login : undefined,
      secureNote: c.type === 2 ? (c.secureNote ?? { type: 0 }) : undefined,
      sshKey: c.type === 5 ? c.sshKey : undefined,
      fields,
      lastKnownRevisionDate: c.revisionDate,
    });
    return { id: c.id, created: false };
  }

  /** Move to trash (default) or delete permanently. Returns false if there is no such item. */
  async delete(nameOrId: string, opts: { permanent?: boolean } = {}): Promise<boolean> {
    const hit = await this.find(nameOrId);
    if (!hit) return false;
    if (opts.permanent) await this.api("DELETE", `/api/ciphers/${hit.c.id}`);
    else await this.api("PUT", `/api/ciphers/${hit.c.id}/delete`);
    return true;
  }
}
