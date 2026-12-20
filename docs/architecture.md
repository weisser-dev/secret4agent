# Architecture

## Actors

- **Human** — approves or declines requests, enters the secret value.
- **Agent** — an LLM-driven tool (Claude Code, Codex, Hermes, ...) that needs
  a secret. It can request and check status; it never sees values.
- **Daemon** — a small local service next to the agent. Holds the ephemeral
  private key, redeems ciphertext, writes the destination file.
- **Relay** — a zero-knowledge server that stores ciphertext and request
  metadata until redemption or expiry. Self-hostable, LAN/Tailscale friendly.

## Flow

```
agent ──request_secret(name, purpose, destination)──▶ daemon
daemon ──create request + ephemeral public key──────▶ relay
human ◀──approval link (purpose shown, masked input)─ relay
human ──encrypt(value, ephemeral public key)────────▶ relay (ciphertext only)
daemon ──redeem once, decrypt locally, write 0600───▶ destination (.env/vault)
agent ◀──receipt (name, destination, timestamp)────── daemon
relay ──delete ciphertext───────────────────────────▶ burn
```

## Design decisions

- Ephemeral keypair per request; private key never leaves the daemon host.
- Browser-side encryption (WebCrypto) so the relay is zero-knowledge.
- Destination allowlist on the daemon: the agent proposes, the daemon's local
  policy decides which paths/vaults are writable.
- Receipts are the only thing returned to the agent — no value, no length,
  no hash.
- Expiry everywhere: requests, links and ciphertexts are short-lived.
