/**
 * The ssh-agent protocol (draft-miller-ssh-agent): list identities, sign, and the
 * session-bind@openssh.com extension, which tells the agent which host a connection is for.
 * Keys are read-only here (they come from the vault): add/remove requests fail.
 */
import { createPublicKey, verify as nodeVerify, constants } from "node:crypto";
import { fingerprint, type SshKey } from "./keys.js";
import { Reader, cat, frame, str, u32 } from "./wire.js";

export const MSG = {
  FAILURE: 5,
  SUCCESS: 6,
  REQUEST_IDENTITIES: 11,
  IDENTITIES_ANSWER: 12,
  SIGN_REQUEST: 13,
  SIGN_RESPONSE: 14,
  EXTENSION: 27,
} as const;

/** One session-bind: the server's host key and the SSH session it signed. */
export interface Binding {
  hostKeyFingerprint: string;
  sessionId: Uint8Array;
  forwarding: boolean;
}

/** Per-connection state. */
export interface Conn {
  bindings: Binding[];
}

export interface SignRequest {
  key: SshKey;
  /** The host the signature is for, when the client said (session-bind) and the data matches. */
  binding?: Binding;
}

export interface Policy {
  /** Keys this socket offers. */
  keys(): SshKey[];
  /** Allow or refuse one signature. */
  allow(req: SignRequest): Promise<boolean>;
}

const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");

/** Verify a host key's signature (SSH wire format) over `data`. */
export function verifyHostSignature(hostKeyBlob: Uint8Array, sigBlob: Uint8Array, data: Uint8Array): boolean {
  try {
    const k = new Reader(hostKeyBlob);
    const type = k.text();
    const s = new Reader(sigBlob);
    const alg = s.text();
    const sig = s.string();
    if (type === "ssh-ed25519" && alg === "ssh-ed25519") {
      const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64url(k.string()) }, format: "jwk" });
      return nodeVerify(null, data, key, sig);
    }
    if (type === "ssh-rsa") {
      const e = k.string(), n = k.string();
      const strip = (b: Uint8Array) => (b[0] === 0 ? b.subarray(1) : b);
      const key = createPublicKey({ key: { kty: "RSA", n: b64url(strip(n)), e: b64url(strip(e)) }, format: "jwk" });
      const hash = alg === "rsa-sha2-512" ? "sha512" : alg === "rsa-sha2-256" ? "sha256" : undefined;
      return !!hash && nodeVerify(hash, data, { key, padding: constants.RSA_PKCS1_PADDING }, sig);
    }
    const ec = type.match(/^ecdsa-sha2-nistp(256|384|521)$/);
    if (ec && alg === type) {
      const bits = ec[1]!;
      const size = bits === "521" ? 66 : Number(bits) / 8;
      k.text();
      const q = k.string();
      const key = createPublicKey({
        key: { kty: "EC", crv: `P-${bits}`, x: b64url(q.subarray(1, 1 + size)), y: b64url(q.subarray(1 + size)) },
        format: "jwk",
      });
      const rs = new Reader(sig);
      const pad = (b: Uint8Array) => {
        const v = b[0] === 0 ? b.subarray(1) : b;
        return cat(new Uint8Array(Math.max(0, size - v.length)), v);
      };
      const p1363 = cat(pad(rs.string()), pad(rs.string()));
      const hash = bits === "256" ? "sha256" : bits === "384" ? "sha384" : "sha512";
      return nodeVerify(hash, data, { key, dsaEncoding: "ieee-p1363" }, p1363);
    }
  } catch {
    // malformed: not verified
  }
  return false;
}

/** Handle one message body (type byte + payload); returns the framed reply. */
export async function handle(body: Uint8Array, conn: Conn, policy: Policy): Promise<Uint8Array> {
  const fail = frame(MSG.FAILURE);
  if (!body.length) return fail;
  const r = new Reader(body.subarray(1));
  try {
    switch (body[0]) {
      case MSG.REQUEST_IDENTITIES: {
        const keys = policy.keys();
        return frame(MSG.IDENTITIES_ANSWER, u32(keys.length), ...keys.flatMap((k) => [str(k.blob), str(k.comment)]));
      }
      case MSG.SIGN_REQUEST: {
        const blob = r.string();
        const data = r.string();
        const flags = r.u32();
        const key = policy.keys().find((k) => eq(k.blob, blob));
        if (!key) return fail;
        // Userauth requests start with the session id: match it to a verified session-bind.
        let binding: Binding | undefined;
        try {
          const sid = new Reader(data).string();
          binding = conn.bindings.find((b) => eq(b.sessionId, sid));
        } catch {
          binding = undefined;
        }
        if (!(await policy.allow({ key, binding }))) return fail;
        return frame(MSG.SIGN_RESPONSE, str(key.sign(data, flags)));
      }
      case MSG.EXTENSION: {
        const name = r.text();
        if (name !== "session-bind@openssh.com") return fail;
        const hostKey = r.string();
        const sessionId = r.string();
        const signature = r.string();
        const forwarding = r.bool();
        // Only trust a binding the host itself signed.
        if (!verifyHostSignature(hostKey, signature, sessionId)) return fail;
        conn.bindings.push({ hostKeyFingerprint: fingerprint(hostKey), sessionId, forwarding });
        return frame(MSG.SUCCESS);
      }
      default:
        return fail;
    }
  } catch {
    return fail;
  }
}
