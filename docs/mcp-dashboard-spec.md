# Spec: MCP tools and dashboard (owner decisions, 2026-12-20)

Binding requirements for the MCP and dashboard parts.

1. **`request_secret` delivers the link actively.** The MCP tool creates the
   request and the approval page and returns the link (plus key fingerprint).
   The agent must send the link to the human right away (chat, Paperclip
   issue, ...). A link must never only be stored somewhere.
2. **Dashboard in safe mode.** Behind the owner's login, LAN only. It shows
   only metadata of requests (name, purpose, destination, agent, expiry,
   status) and allows revoking. Approving and entering values works **only**
   through the exact approval link with its token, never from the dashboard.
   No values, no lengths, no hashes in the dashboard.
3. **`secret_status` returns status and receipts only**, never the value.

Implementation: approval token in the link fragment (`/r/<id>#<token>`),
required by `GET/POST /api/approval/:id` and `/decline`; dashboard API returns
id, name, purpose, destination, requester, status, createdAt, expiresAt only;
revoke is a same-origin JSON POST. Covered by `test/relay.test.js` and
`test/mcp.test.js`.

## Rattle

A rewrite in Rattle (verified core with `requires`/`ensures` for the request
state machine) was evaluated and dropped for now: there are no prebuilt
toolchains, and bootstrapping the compiler needs 4-6 hours on 12 cores with
32 GiB of memory (the target host has 8 cores and 15 GB shared with all
services). The std library has fs/net/process/thread but no TLS, HTTP, JSON
or crypto, so the browser crypto and the daemon's ECDH/AES-GCM would stay in
JS anyway. See issue "Rattle spike" for the plan if this is picked up again.
