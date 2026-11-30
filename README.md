# @webfuse/bitwarden-sdk

A small, dependency-free client for **Bitwarden-compatible servers** (Bitwarden, Vaultwarden,
[Warden](https://github.com/stkevintan/warden-worker)): log in, then list, read, create, update
and delete items in a personal vault. All encryption happens in the client, so the server only
ever sees ciphertext. It uses WebCrypto only and runs in **Cloudflare Workers, browsers,
Node ≥ 20, Deno and Bun**.

```sh
npm install @webfuse/bitwarden-sdk
```

## Usage

```ts
import { BitwardenClient } from "@webfuse/bitwarden-sdk";

const bw = await BitwardenClient.login({
  server: "https://vault.example.com",
  email: "bot@example.com",
  password: process.env.BW_PASSWORD!,
  device: { id: "3f0c2a8e-…", name: "my-service" }, // a stable UUID of your choosing
});

await bw.list();                          // [{ id, name, hasPassword, fieldNames, … }]  names only
await bw.get("github");                   // fully decrypted item
await bw.create({ name: "api", login: { username: "me", password: "s3cret" } });
await bw.setValue("api", "rotated");              // set a login's password
await bw.setValue("api", "eu-west-1", "region");  // set (or add) a hidden custom field
await bw.update("api", { notes: "rotated monthly" });
await bw.delete("api");                   // to trash; { permanent: true } to delete
```

### Where the KDF is too slow (Cloudflare Workers)

Logging in runs the account's KDF (PBKDF2 at 600 000 rounds by default), which takes far
longer than the free Workers plan's 10 ms of CPU per request. Do it once elsewhere (e.g. in CI)
and give the Worker the result:

```ts
// CI / your machine
const keys = (await BitwardenClient.login({ … })).exportKeys();  // { email, loginHash, userKey }
// store the three values as Worker secrets

// Worker
const bw = BitwardenClient.fromKeys({ server, device, keys: { email, loginHash, userKey } });
```

`loginHash` lets a client log in and `userKey` decrypts the vault. Treat both like the master
password. Changing the master password invalidates them.

### Argon2id accounts

Pass an Argon2id implementation (kept out of the dependencies), for example from `hash-wasm`:

```ts
import { argon2id } from "hash-wasm";

await BitwardenClient.login({
  …,
  argon2id: (o) => argon2id({ password: o.password, salt: o.salt, iterations: o.iterations,
    memorySize: o.memoryKiB, parallelism: o.parallelism, hashLength: 32, outputType: "binary" }),
});
```

### Lower level

`encryptString` / `decryptString` (type-2 EncStrings: AES-256-CBC + HMAC-SHA256),
`deriveMasterKey`, `masterPasswordHash`, `stretchMasterKey`, `randomKey`, `randomToken`, and
`BitwardenClient.register()` (creates an account where the server allows sign-ups).

## Scope

| Supported | Not supported (yet) |
|---|---|
| Personal vault: login, secure-note and SSH-key items (read), custom fields, URIs, TOTP secret | Organizations and collections (RSA) |
| Per-item keys written by current Bitwarden clients | Attachments, Sends, folders management |
| PBKDF2 and Argon2id (bring your own) | Two-factor login, API-key (`client_credentials`) login |
| Refresh tokens, PascalCase or camelCase servers | Card and identity item types (they are skipped); creating SSH-key items |

## Compatibility

Tested in CI against **Vaultwarden** with the official **`bw` CLI** (2026.7.0 and latest):
items written by this library are read back by `bw`, and items written by `bw` are read and
updated here. Also used
in production against Warden.

## Security notes

- Values are only decrypted by `get()`; `list()` decrypts names and field names only.
- Errors never include plaintext or keys.
- This library is not affiliated with or endorsed by Bitwarden, Inc.

## warden-ssh-agent

[`agent/`](agent/README.md) is an ssh-agent built on this library, with a separate
host-restricted socket for AI agents and automation.

## License

MIT
