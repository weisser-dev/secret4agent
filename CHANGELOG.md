# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/weisser-dev/secret4agent/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/weisser-dev/secret4agent/releases/tag/v0.1.0
