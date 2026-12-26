# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-26

### Fixed

- Password managers (1Password, Google, Bitwarden, LastPass) no longer offer saved logins or password
  suggestions on the secret field. It is a text field masked with CSS; browsers without CSS masking keep
  the password field.

## [0.3.0] - 2026-12-20

### Added

- `deliver_secret` (MCP) for the other direction, agent to human: the daemon
  generates a password (optionally also writing it to a `.env` file) or reads
  a value from a local `.env` file, seals it with a random key that only goes
  into the link fragment and uploads ciphertext. One-time view page `/v/<id>`
  with an explicit "Reveal once" click, burn after view, short expiry.
  `secret_status` reports `viewed`.
- Dashboard lists deliveries too (metadata only).

### Changed

- Approval links use `?t=<token>` instead of `#<token>` so they survive a
  login redirect in front of the relay (the fragment was lost after the
  servDash login). Old `#` links still work. The page removes the token from
  the address bar.
- The approval page shows the error type when encrypting or sending fails.

## [0.2.0] - 2026-12-20

### Added

- MCP server (`secret4agent mcp`, JSON-RPC over stdio) with `request_secret`
  (creates the request, starts a detached waiter, returns link and fingerprint)
  and `secret_status` (status and receipts only).
- Dashboard (`/dashboard`): metadata of requests (name, purpose, destination,
  agent, expiry, status) and revoke. It cannot approve.
- Receipts on the daemon side (`<state dir>/receipts`, metadata only).
- `S4A_CREATE_TOKEN_FILE` as an alternative to `S4A_CREATE_TOKEN`.

### Changed

- **Breaking:** approval links carry an approval token in the URL fragment
  (`/r/<id>#<token>`). Reading the request, approving and declining need it;
  a request id alone (for example from the dashboard) is not enough.

## [0.1.0] - 2026-12-20

### Added

- Relay: in-memory request store, one-time redemption that burns the
  ciphertext, short expiry (default 15 min, max 24 h), optional create token,
  metadata-only audit log, strict security headers (CSP, no-store, no-referrer).
- Approval page: name, purpose, destination, requester, expiry and key
  fingerprint; masked input; browser-side encryption (ECDH P-256, HKDF-SHA-256,
  AES-256-GCM, bound to request id/name/destination, padded to 256-byte
  blocks); decline button; English and German.
- CLI/daemon: `request` (ephemeral key pair, approval link), `wait`, `redeem`
  (routine mode), `list`; destination allowlist; atomic `0600` `.env` writes;
  receipts without value, length or hash.
- Dockerfile (Node 22 Alpine, no npm at runtime), example compose file, tests.

[Unreleased]: https://github.com/weisser-dev/secret4agent/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/weisser-dev/secret4agent/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/weisser-dev/secret4agent/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/weisser-dev/secret4agent/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/weisser-dev/secret4agent/releases/tag/v0.1.0
