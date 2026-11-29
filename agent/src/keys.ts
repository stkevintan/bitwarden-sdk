/**
 * OpenSSH private keys (openssh-key-v1, unencrypted, as Bitwarden stores them) and signing
 * with Node's crypto: ssh-ed25519, ssh-rsa (rsa-sha2-256/512), ecdsa-sha2-nistp256/384/521.
 */
import { createHash, createPrivateKey, sign as nodeSign, constants, type KeyObject } from "node:crypto";
import { Reader, cat, mpint, str } from "./wire.js";

export interface SshKey {
  type: string;
  /** Public key blob (wire format). */
  blob: Uint8Array;
  comment: string;
  fingerprint: string;
  /** Signature blob for the agent's SIGN_RESPONSE. `flags` = SSH_AGENT_RSA_SHA2_256/512. */
  sign(data: Uint8Array, flags: number): Uint8Array;
}

export const SSH_AGENT_RSA_SHA2_256 = 2;
export const SSH_AGENT_RSA_SHA2_512 = 4;

const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
/** Big-endian integer without leading zero bytes, for JWK. */
const trim = (b: Uint8Array) => {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
};
const big = (b: Uint8Array) => BigInt("0x" + (Buffer.from(b).toString("hex") || "0"));
const bytes = (n: bigint) => {
  let h = n.toString(16);
  if (h.length % 2) h = "0" + h;
  return new Uint8Array(Buffer.from(h, "hex"));
};

export function fingerprint(blob: Uint8Array): string {
  return "SHA256:" + createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
}

const CURVES: Record<string, { crv: string; hash: string; size: number }> = {
  nistp256: { crv: "P-256", hash: "sha256", size: 32 },
  nistp384: { crv: "P-384", hash: "sha384", size: 48 },
  nistp521: { crv: "P-521", hash: "sha512", size: 66 },
};

function make(type: string, blob: Uint8Array, comment: string, key: KeyObject, signer: (data: Uint8Array, flags: number) => Uint8Array): SshKey {
  void key;
  return { type, blob, comment, fingerprint: fingerprint(blob), sign: signer };
}

/** Parse an OpenSSH private key (PEM text). Throws on encrypted or unsupported keys. */
export function parsePrivateKey(pem: string): SshKey {
  const m = pem.match(/-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/);
  if (!m) throw new Error("not an OpenSSH private key");
  const raw = new Uint8Array(Buffer.from(m[1]!.replace(/\s+/g, ""), "base64"));
  const magic = "openssh-key-v1\0";
  if (Buffer.from(raw.subarray(0, magic.length)).toString("latin1") !== magic) throw new Error("bad key magic");
  const r = new Reader(raw.subarray(magic.length));
  const cipher = r.text();
  r.text(); // kdf name
  r.string(); // kdf options
  if (cipher !== "none") throw new Error("passphrase-protected keys are not supported; store the key unencrypted in the vault");
  if (r.u32() !== 1) throw new Error("expected exactly one key");
  const blob = r.string();
  const p = new Reader(r.string());
  if (p.u32() !== p.u32()) throw new Error("corrupt private key (check bytes differ)");
  const type = p.text();

  if (type === "ssh-ed25519") {
    const pub = p.string();
    const priv = p.string(); // seed (32) || public (32)
    const comment = p.text();
    const key = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", d: b64url(priv.subarray(0, 32)), x: b64url(pub) }, format: "jwk" });
    return make(type, blob, comment, key, (data) => cat(str(type), str(new Uint8Array(nodeSign(null, data, key)))));
  }

  if (type === "ssh-rsa") {
    const n = p.string(), e = p.string(), d = p.string(), iqmp = p.string(), pp = p.string(), q = p.string();
    const comment = p.text();
    const D = big(d);
    const key = createPrivateKey({
      key: {
        kty: "RSA",
        n: b64url(trim(n)),
        e: b64url(trim(e)),
        d: b64url(trim(d)),
        p: b64url(trim(pp)),
        q: b64url(trim(q)),
        dp: b64url(bytes(D % (big(pp) - 1n))),
        dq: b64url(bytes(D % (big(q) - 1n))),
        qi: b64url(trim(iqmp)),
      },
      format: "jwk",
    });
    return make(type, blob, comment, key, (data, flags) => {
      const [name, hash] = flags & SSH_AGENT_RSA_SHA2_512 ? ["rsa-sha2-512", "sha512"] : flags & SSH_AGENT_RSA_SHA2_256 ? ["rsa-sha2-256", "sha256"] : ["ssh-rsa", "sha1"];
      return cat(str(name!), str(new Uint8Array(nodeSign(hash!, data, { key, padding: constants.RSA_PKCS1_PADDING }))));
    });
  }

  const ec = type.match(/^ecdsa-sha2-(nistp256|nistp384|nistp521)$/);
  if (ec) {
    const c = CURVES[ec[1]!]!;
    p.text(); // curve name
    const q = p.string(); // 0x04 || X || Y
    const d = p.string();
    const comment = p.text();
    const x = q.subarray(1, 1 + c.size), y = q.subarray(1 + c.size);
    const dd = trim(d);
    const dPadded = cat(new Uint8Array(Math.max(0, c.size - dd.length)), dd);
    const key = createPrivateKey({ key: { kty: "EC", crv: c.crv, x: b64url(x), y: b64url(y), d: b64url(dPadded) }, format: "jwk" });
    return make(type, blob, comment, key, (data) => {
      const sig = new Uint8Array(nodeSign(c.hash, data, { key, dsaEncoding: "ieee-p1363" }));
      const half = sig.length / 2;
      return cat(str(type), str(cat(mpint(sig.subarray(0, half)), mpint(sig.subarray(half)))));
    });
  }

  throw new Error(`unsupported key type ${type}`);
}
