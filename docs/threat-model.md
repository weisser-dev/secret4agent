# Threat model

## Protected against

- Secrets leaking into chat transcripts, model context or agent logs.
- A compromised or curious relay operator (ciphertext only).
- Replay: one-time redemption, short expiry, burn after read.
- Purpose confusion: the human sees name, purpose and destination before
  entering a value; approval is bound to that request.
- Agent exfiltration of delivered values through the tool interface: the
  agent receives receipts only.

## Not protected against

- A fully compromised agent host: if an attacker controls the machine that
  runs the daemon and the destination file, they can read the secret there.
  secret4agent keeps values out of the conversation, not off the host.
- A human approving a request they did not read. The UI must make purpose
  and destination impossible to miss.
- Link-preview bots burning one-time links: redemption requires the daemon's
  key, not just opening the link; approval links are separate from redeem.

## Rules

- Never log values, lengths or hashes of values.
- Never return a value through MCP/CLI to an agent.
- Destinations are written atomically with `0600` permissions.
- All metadata audit entries are append-only and value-free.

## Deliveries (agent to human)

- The value exists in plaintext in the daemon process while it is generated
  or read and sealed, and in the destination file if one is given. It never
  enters the model context or the MCP channel.
- The view link (`/v/<id>#<key>`) is a bearer capability. The key is only in
  the fragment, so the relay and proxies never see it; the agent does see the
  link. Burn after the first reveal makes misuse visible ("already
  revealed") but cannot prevent it. Keep browser paths behind a login.
- Reveal needs a same-origin POST, so link previews that only GET the page do
  not burn it.
