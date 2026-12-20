// MCP server (JSON-RPC 2.0 over stdio, newline-delimited) exposing request_secret and secret_status.
// Agents get approval links and receipts, never values. Logs go to stderr; stdout carries protocol only.

import { spawn } from 'node:child_process';
import readline from 'node:readline';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequest, createTokenFromEnv, defaultStateDir, deliverSecret, deliveryStatuses, loadStates, peekStatus, readReceipt, DaemonError } from './daemon.js';
import { VERSION } from './version.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'secret4agent.js');
const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

const TOOLS = [
  {
    name: 'request_secret',
    title: 'Request a secret from the human',
    description:
      'Ask the human for a secret (API key, token, password) without it ever entering the chat. ' +
      'Creates a one-time request and returns an approval link. You MUST send that link to the human right away, ' +
      'verbatim, in your reply (and in any issue/ticket you are working on); never only store it. The human opens it, ' +
      'checks name/purpose/destination and enters the value; a local daemon writes it into the destination .env ' +
      'file. You will never see the value. Use secret_status to follow up.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Environment variable name, e.g. OPENROUTER_API_KEY', pattern: '^[A-Za-z_][A-Za-z0-9_]{0,127}$' },
        purpose: { type: 'string', description: 'Why the secret is needed, shown to the human', maxLength: 500 },
        destination: { type: 'string', description: 'Absolute path of the .env file to write (must be allowed by the daemon policy)' },
        ttl_seconds: { type: 'integer', description: 'Lifetime of the request in seconds (default 900)', minimum: 60, maximum: 86400 },
      },
      required: ['name', 'purpose', 'destination'],
      additionalProperties: false,
    },
  },
  {
    name: 'deliver_secret',
    title: 'Give the human a secret',
    description:
      'Hand a secret to the human (e.g. a generated admin password) without you ever seeing it. The local daemon ' +
      'generates the value (source "generate", optionally also writing it as NAME=value into a .env destination) or ' +
      'reads it from a local .env file (source "env:/abs/path.env#KEY"), encrypts it with a key that only exists in ' +
      'the link fragment and uploads ciphertext. Returns a one-time view link: send it to the human right away, ' +
      'verbatim. Do not open the link yourself; it burns on first view. You get the link and receipts, never the value.',
    inputSchema: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Name of the secret, e.g. PAPERCLIP_ADMIN_PASSWORD', pattern: '^[A-Za-z_][A-Za-z0-9_]{0,127}$' },
        purpose: { type: 'string', description: 'What it is for, shown to the human', maxLength: 500 },
        source: { type: 'string', description: '"generate" (default) or "env:/absolute/path.env#KEY"' },
        length: { type: 'integer', description: 'Length of a generated password (16..256, default 32)', minimum: 16, maximum: 256 },
        destination: { type: 'string', description: 'With source "generate": also write NAME=value into this .env file (allowed dirs only)' },
        ttl_seconds: { type: 'integer', description: 'Lifetime of the link in seconds (default 900)', minimum: 60, maximum: 86400 },
      },
      required: ['name', 'purpose'],
      additionalProperties: false,
    },
  },
  {
    name: 'secret_status',
    title: 'Status of secret requests',
    description:
      'Status or receipt of secret requests and deliveries of this daemon: pending, approved, delivered, viewed, declined, revoked, expired. ' +
      'Returns metadata only (name, destination, time), never the value, its length or a hash.',
    inputSchema: {
      type: 'object',
      properties: { id: { type: 'string', description: 'Request id from request_secret; omit to list all known requests' } },
      additionalProperties: false,
    },
  },
];

function text(obj, summary) {
  return { content: [{ type: 'text', text: summary }], structuredContent: obj };
}

function startWaiter(id) {
  if (process.env.S4A_MCP_AUTOWAIT === '0') return false;
  const child = spawn(process.execPath, [CLI, 'wait', id], { detached: true, stdio: 'ignore', env: process.env });
  child.unref();
  return true;
}

async function requestSecret(args) {
  const relay = process.env.S4A_RELAY;
  const req = await createRequest({
    relay,
    createToken: await createTokenFromEnv(),
    name: args.name,
    purpose: args.purpose,
    dest: args.destination,
    ttlSeconds: args.ttl_seconds,
    requester: process.env.S4A_REQUESTER || 'agent (MCP)',
    hostLabel: process.env.S4A_HOST_LABEL,
    stateDir: defaultStateDir(),
  });
  const waiting = startWaiter(req.id);
  const result = { ...req, status: 'pending', daemon: waiting ? 'waiting' : 'not started (run: secret4agent wait)' };
  return text(
    result,
    [
      'Send this approval link to the human now, verbatim:',
      req.approveUrl,
      `Key fingerprint (shown on the page): ${req.fingerprint}`,
      `Secret: ${req.name} -> ${req.destination}`,
      `Expires: ${req.expiresAt}`,
      `Request id: ${req.id}`,
      waiting ? 'A daemon is waiting and will write the value once approved. You will never see the value.' : 'No daemon started; run `secret4agent wait` to redeem.',
    ].join('\n'),
  );
}

async function deliverTool(args) {
  const d = await deliverSecret({
    relay: process.env.S4A_RELAY,
    createToken: await createTokenFromEnv(),
    name: args.name,
    purpose: args.purpose,
    source: args.source || 'generate',
    length: args.length,
    destination: args.destination,
    ttlSeconds: args.ttl_seconds,
    requester: process.env.S4A_REQUESTER || 'agent (MCP)',
  });
  return text(
    { ...d, status: 'pending' },
    [
      'Send this one-time view link to the human now, verbatim. Do not open it yourself (it burns on first view):',
      d.viewUrl,
      `Secret: ${d.name} (${d.source === 'generate' ? 'generated by the daemon' : 'read from a local .env file'})${d.wroteTo ? `, also written to ${d.wroteTo}` : ''}`,
      `Expires: ${d.expiresAt}`,
      `Delivery id: ${d.id}`,
      'You will never see the value. Use secret_status to see whether it was viewed.',
    ].join('\n'),
  );
}

async function secretStatus(args) {
  const stateDir = defaultStateDir();
  const ids = args.id ? [args.id] : [];
  const rows = [];
  for (const st of await loadStates(stateDir, ids)) {
    rows.push({ id: st.id, name: st.name, destination: st.destination, status: await peekStatus(st), expiresAt: st.expiresAt });
  }
  rows.push(...(await deliveryStatuses(stateDir, ids)));
  if (args.id && !rows.length) {
    const receipt = await readReceipt(args.id, stateDir);
    rows.push(receipt || { id: args.id, status: 'unknown' });
  }
  if (!args.id) {
    const fs = await import('node:fs/promises');
    const files = await fs.readdir(path.join(stateDir, 'receipts')).catch(() => []);
    for (const f of files.filter((x) => x.endsWith('.json')).slice(-20)) {
      const r = await readReceipt(f.slice(0, -5), stateDir);
      if (r) rows.push(r);
    }
  }
  const lines = rows.length
    ? rows.map((r) => `${r.status} ${r.name || ''} -> ${r.destination || ''}${r.at ? ` at ${r.at}` : ''}${r.expiresAt ? ` (expires ${r.expiresAt})` : ''} [${r.id}]`)
    : ['no requests'];
  return text({ requests: rows }, lines.join('\n'));
}

export async function handleMessage(msg) {
  const { id, method, params } = msg;
  const reply = (result) => ({ jsonrpc: '2.0', id, result });
  const fail = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  if (method === 'initialize') {
    const requested = params && params.protocolVersion;
    return reply({
      protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: 'secret4agent', version: VERSION },
      instructions: 'Use request_secret whenever you need a credential; always deliver the returned approval link to the human. Never ask for secrets in chat.',
    });
  }
  if (id === undefined) return null; // notifications (initialized, cancelled, ...)
  if (method === 'ping') return reply({});
  if (method === 'tools/list') return reply({ tools: TOOLS });
  if (method === 'tools/call') {
    const name = params && params.name;
    const args = (params && params.arguments) || {};
    try {
      if (name === 'request_secret') return reply(await requestSecret(args));
      if (name === 'deliver_secret') return reply(await deliverTool(args));
      if (name === 'secret_status') return reply(await secretStatus(args));
      return fail(-32602, `unknown tool: ${name}`);
    } catch (err) {
      const message = err instanceof DaemonError ? err.message : `request failed: ${err && err.message}`;
      return reply({ content: [{ type: 'text', text: message }], isError: true });
    }
  }
  return fail(-32601, `method not found: ${method}`);
}

export async function runMcpServer() {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  const write = (obj) => obj && process.stdout.write(JSON.stringify(obj) + '\n');
  const pending = new Set();
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }
    const p = handleMessage(msg).then(write, (err) => write({ jsonrpc: '2.0', id: msg.id ?? null, error: { code: -32603, message: String(err && err.message) } }));
    pending.add(p);
    p.finally(() => pending.delete(p));
  });
  await new Promise((resolve) => rl.on('close', resolve));
  await Promise.all(pending);
}
