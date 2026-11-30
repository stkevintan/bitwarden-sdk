# @webfuse/warden-ssh-agent

An ssh-agent whose keys live in a Bitwarden-compatible vault (Bitwarden, Vaultwarden,
[Warden](https://github.com/stkevintan/warden-worker)), built on
[`@webfuse/bitwarden-sdk`](../README.md). Private keys are decrypted into memory only; nothing is
written to disk except a signature log.

It serves **two sockets**:

| Socket | Keys | Meant for |
|---|---|---|
| personal | every SSH-key item | you |
| agents | only items with custom field `agent` = `true` | AI agents, scripts, CI on this machine |

Per item, on the agents socket:

| Custom field | Effect |
|---|---|
| `agent_hosts` | host-key fingerprints (`SHA256:…`, comma or space separated) the key may sign for. Enforced with OpenSSH's `session-bind@openssh.com` (OpenSSH ≥ 8.9): the server proves its host key, and signatures for other hosts are refused. Get fingerprints with `warden-ssh-agent hostkey HOST`. |
| `confirm` = `true` | ask before each signature (also applies on the personal socket) |
| `agent_forwarding` = `true` | allow use through forwarded agents (refused by default) |

Every signature, allowed or refused, is logged as a JSON line
(`~/.local/state/warden-ssh-agent/sign.log` by default).

## Use

```sh
npx @webfuse/warden-ssh-agent start --server https://vault.example.com --email you@example.com
# Vault master password: ********
# SSH_AUTH_SOCK=/run/user/1000/warden-ssh-agent.sock; export SSH_AUTH_SOCK;
# # for AI agents and automation: SSH_AUTH_SOCK=/run/user/1000/warden-ssh-agent-agents.sock
```

Options: `--socket PATH`, `--agent-socket PATH` or `--no-agent-socket`, `--confirm` (ask for every
signature on the personal socket), `--approve-cmd CMD` (approval hook: exit 0 approves; gets
`WSA_SOCKET`, `WSA_KEY`, `WSA_HOST`, e.g. a script that sends a push notification and waits),
`--log FILE`, `--refresh MINUTES` (re-read keys from the vault, default 5). Without
`--approve-cmd`, confirmations use `$SSH_ASKPASS`; with neither, confirmations are refused.

The password can also come from `WARDEN_PASSWORD` (e.g. a systemd credential). On Windows the
sockets are named pipes (`\\.\pipe\warden-ssh-agent`, `…-agents`); set `SSH_AUTH_SOCK` to them.

Supported keys: ssh-ed25519, ssh-rsa (rsa-sha2-256/512), ecdsa-sha2-nistp256/384/521, stored
unencrypted in the vault item (as Bitwarden apps store them).

## License

MIT
