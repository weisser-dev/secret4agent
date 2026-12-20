#!/usr/bin/env node
// secret4agent CLI: relay server and agent-side daemon.
// Prints approval links and receipts only, never secret values.

import { parseArgs } from 'node:util';
import { createRelay } from '../src/relay.js';
import { createRequest, loadStates, waitAll, checkOnce, defaultStateDir, createTokenFromEnv, DaemonError } from '../src/daemon.js';
import { runMcpServer } from '../src/mcp.js';
import { VERSION } from '../src/version.js';

const HELP = `secret4agent ${VERSION}

Usage:
  secret4agent relay [--port 8080]
      Runs the relay. Env: S4A_PUBLIC_URL, S4A_CREATE_TOKEN, S4A_DEFAULT_TTL, S4A_MAX_TTL, S4A_PORT.

  secret4agent request --name NAME --purpose TEXT --dest PATH [--ttl SECONDS] [--requester WHO] [--wait]
      Creates a request with a fresh key pair and prints the approval link.
      With --wait it keeps polling and redeems once the human approved.

  secret4agent wait [ID...] [--timeout SECONDS]
      Waits for pending requests (all if no ID) and redeems them once.

  secret4agent redeem
      One pass over all pending requests (for cron/routines): redeems approved ones.

  secret4agent list
      Lists pending requests of this daemon (metadata only).

  secret4agent mcp
      MCP server over stdio (tools request_secret, secret_status). Uses the daemon settings below;
      request_secret starts a detached waiter that redeems once the human approved.

Common options / env:
  --relay URL        S4A_RELAY         relay base URL used by the daemon
                     S4A_CREATE_TOKEN  bearer token for creating requests (if the relay requires one)
                     S4A_CREATE_TOKEN_FILE  file holding that token (instead of the variable)
                     S4A_STATE_DIR     private key/state directory (default ~/.secret4agent, 0700)
                     S4A_ALLOWED_DIRS  colon-separated directories the daemon may write to (default: cwd)
                     S4A_HOST_LABEL    host name shown with the destination on the approval page
  --json             machine-readable output (receipts only)
  --version, --help
`;

const options = {
  relay: { type: 'string' },
  name: { type: 'string' },
  purpose: { type: 'string' },
  dest: { type: 'string' },
  ttl: { type: 'string' },
  requester: { type: 'string' },
  port: { type: 'string' },
  timeout: { type: 'string' },
  wait: { type: 'boolean' },
  json: { type: 'boolean' },
  version: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
};

function receiptLine(r, json) {
  if (json) return JSON.stringify(r);
  if (r.status === 'delivered') return `delivered ${r.name} -> ${r.destination} at ${r.deliveredAt}`;
  return `${r.status} ${r.name} -> ${r.destination}${r.error ? ` (${r.error})` : ''}`;
}

async function main() {
  const { values, positionals } = parseArgs({ options, allowPositionals: true });
  const cmd = positionals[0];
  if (values.version) return console.log(VERSION);
  if (values.help || !cmd) return console.log(HELP);
  const relay = values.relay || process.env.S4A_RELAY;
  const stateDir = defaultStateDir();
  const json = Boolean(values.json);
  const pollMs = Number(process.env.S4A_POLL_MS || 3000);

  if (cmd === 'relay') {
    const port = Number(values.port || process.env.S4A_PORT || 8080);
    const server = createRelay({
      publicUrl: process.env.S4A_PUBLIC_URL,
      createToken: process.env.S4A_CREATE_TOKEN,
      defaultTtl: process.env.S4A_DEFAULT_TTL ? Number(process.env.S4A_DEFAULT_TTL) : undefined,
      maxTtl: process.env.S4A_MAX_TTL ? Number(process.env.S4A_MAX_TTL) : undefined,
    });
    server.listen(port, () => console.log(JSON.stringify({ event: 'listening', port, version: VERSION })));
    const stop = () => server.close(() => process.exit(0));
    process.on('SIGTERM', stop);
    process.on('SIGINT', stop);
    return;
  }

  if (cmd === 'request') {
    const req = await createRequest({
      relay,
      createToken: await createTokenFromEnv(),
      name: values.name,
      purpose: values.purpose,
      dest: values.dest,
      ttlSeconds: values.ttl ? Number(values.ttl) : undefined,
      requester: values.requester,
      hostLabel: process.env.S4A_HOST_LABEL,
      stateDir,
    });
    if (json) console.log(JSON.stringify({ event: 'requested', ...req }));
    else {
      console.log(`requested ${req.name} -> ${req.destination}`);
      console.log(`approve:     ${req.approveUrl}`);
      console.log(`fingerprint: ${req.fingerprint}`);
      console.log(`expires:     ${req.expiresAt}`);
      console.log(`id:          ${req.id}`);
    }
    if (!values.wait) return;
    const states = await loadStates(stateDir, [req.id]);
    const results = await waitAll(states, { stateDir, intervalMs: pollMs, onResult: (r) => console.log(receiptLine(r, json)) });
    process.exitCode = results.every((r) => r.status === 'delivered') ? 0 : 1;
    return;
  }

  if (cmd === 'wait') {
    const states = await loadStates(stateDir, positionals.slice(1));
    if (!states.length) return console.log(json ? '[]' : 'no pending requests');
    const timeoutMs = values.timeout ? Number(values.timeout) * 1000 : 0;
    const results = await waitAll(states, { stateDir, intervalMs: pollMs, timeoutMs, onResult: (r) => console.log(receiptLine(r, json)) });
    for (const r of results.filter((x) => x.status === 'waiting_timeout')) console.log(receiptLine(r, json));
    process.exitCode = results.every((r) => r.status === 'delivered') ? 0 : 1;
    return;
  }

  if (cmd === 'redeem') {
    const states = await loadStates(stateDir);
    for (const st of states) {
      try {
        const r = await checkOnce(st, { stateDir });
        if (r.status !== 'pending') console.log(receiptLine(r, json));
      } catch (err) {
        console.log(receiptLine({ id: st.id, name: st.name, destination: st.destination, status: 'error', error: err.message }, json));
        process.exitCode = 1;
      }
    }
    return;
  }

  if (cmd === 'mcp') {
    await runMcpServer();
    return;
  }

  if (cmd === 'list') {
    const states = await loadStates(stateDir);
    const rows = states.map(({ id, name, destination, approveUrl, expiresAt }) => ({ id, name, destination, approveUrl, expiresAt }));
    if (json) return console.log(JSON.stringify(rows));
    if (!rows.length) return console.log('no pending requests');
    for (const r of rows) console.log(`${r.id}  ${r.name} -> ${r.destination}  expires ${r.expiresAt}  ${r.approveUrl}`);
    return;
  }

  console.error(`unknown command: ${cmd}\n`);
  console.log(HELP);
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(err instanceof DaemonError ? `error: ${err.message}` : `error: ${err && err.message}`);
  process.exitCode = 1;
});
