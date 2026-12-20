// MCP over stdio: initialize, tools/list, request_secret (auto waiter), approval, secret_status receipt.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { seal, openFromLink } from '../web/seal.js';
import { startRelay, browserApprove } from './helpers.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'secret4agent.js');
const DUMMY = 'gsk_dummy_value_for_mcp_test_only';

function mcpClient(env) {
  const child = spawn(process.execPath, [CLI, 'mcp'], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
  const waiting = new Map();
  const raw = [];
  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    raw.push(line);
    const msg = JSON.parse(line);
    waiting.get(msg.id)?.(msg);
  });
  let n = 0;
  const call = (method, params) =>
    new Promise((resolve) => {
      const id = ++n;
      waiting.set(id, resolve);
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  const notify = (method) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method }) + '\n');
  return { call, notify, raw, close: () => child.stdin.end() };
}

test('MCP request_secret -> approval -> delivered, agent sees link and receipt only', async () => {
  const relay = await startRelay({ createToken: 'tok' });
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 's4a-mcp-'));
  await fs.mkdir(path.join(dir, 'target'));
  await fs.writeFile(path.join(dir, 'token'), 'tok\n', { mode: 0o600 });
  const env = {
    S4A_RELAY: relay.url,
    S4A_CREATE_TOKEN: '',
    S4A_CREATE_TOKEN_FILE: path.join(dir, 'token'),
    S4A_STATE_DIR: path.join(dir, 'state'),
    S4A_ALLOWED_DIRS: path.join(dir, 'target'),
    S4A_POLL_MS: '50',
  };
  const mcp = mcpClient(env);
  try {
    const init = await mcp.call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
    assert.equal(init.result.serverInfo.name, 'secret4agent');
    assert.equal(init.result.protocolVersion, '2025-06-18');
    mcp.notify('notifications/initialized');
    const list = await mcp.call('tools/list', {});
    assert.deepEqual(list.result.tools.map((t) => t.name), ['request_secret', 'deliver_secret', 'secret_status']);

    const dest = path.join(dir, 'target', 'hermes.env');
    const res = await mcp.call('tools/call', { name: 'request_secret', arguments: { name: 'GROQ_API_KEY', purpose: 'mcp test', destination: dest, ttl_seconds: 120 } });
    assert.ok(!res.result.isError, res.result.content?.[0]?.text);
    const { approveUrl, id, fingerprint } = res.result.structuredContent;
    assert.match(res.result.content[0].text, /Send this approval link to the human now/);
    assert.ok(res.result.content[0].text.includes(approveUrl));
    assert.match(fingerprint, /^[0-9a-f]{4} /);

    const pending = await mcp.call('tools/call', { name: 'secret_status', arguments: { id } });
    assert.equal(pending.result.structuredContent.requests[0].status, 'pending');

    assert.equal((await browserApprove(relay.url, approveUrl, DUMMY, { seal })).status, 200);
    // the detached waiter started by request_secret redeems on its own
    let status;
    for (let i = 0; i < 300 && status !== 'delivered'; i++) {
      await new Promise((r) => setTimeout(r, 50));
      status = (await mcp.call('tools/call', { name: 'secret_status', arguments: { id } })).result.structuredContent.requests[0].status;
    }
    assert.equal(status, 'delivered');
    assert.equal(await fs.readFile(dest, 'utf8'), `GROQ_API_KEY=${DUMMY}\n`);

    const all = await mcp.call('tools/call', { name: 'secret_status', arguments: {} });
    assert.equal(all.result.structuredContent.requests.length, 1);
    assert.ok(!mcp.raw.join('\n').includes(DUMMY), 'the value never crosses the MCP channel');

    const bad = await mcp.call('tools/call', { name: 'request_secret', arguments: { name: 'X', purpose: 'p', destination: path.join(dir, 'outside.env') } });
    assert.equal(bad.result.isError, true);
    assert.match(bad.result.content[0].text, /not allowed/);
  } finally {
    mcp.close();
    await relay.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('MCP deliver_secret: generated value reaches the human once, agent sees link and receipt only', async () => {
  const relay = await startRelay({ createToken: 'tok' });
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 's4a-deliver-'));
  await fs.mkdir(path.join(dir, 'target'));
  const env = {
    S4A_RELAY: relay.url,
    S4A_CREATE_TOKEN: 'tok',
    S4A_STATE_DIR: path.join(dir, 'state'),
    S4A_ALLOWED_DIRS: path.join(dir, 'target'),
  };
  const mcp = mcpClient(env);
  try {
    await mcp.call('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } });
    const dest = path.join(dir, 'target', 'paperclip.env');
    const res = await mcp.call('tools/call', {
      name: 'deliver_secret',
      arguments: { name: 'PAPERCLIP_ADMIN_PASSWORD', purpose: 'admin login', source: 'generate', length: 24, destination: dest, ttl_seconds: 120 },
    });
    assert.ok(!res.result.isError, res.result.content?.[0]?.text);
    const { viewUrl, id } = res.result.structuredContent;
    assert.match(viewUrl, /\/v\/[A-Za-z0-9_-]{22}#[A-Za-z0-9_-]{43}$/);

    // the service got the value, the agent did not
    const stored = (await fs.readFile(dest, 'utf8')).trim().split('=').slice(1).join('=');
    assert.equal(stored.length, 24);
    assert.ok(!mcp.raw.join('\n').includes(stored), 'value never crosses the MCP channel');

    // dashboard: metadata only
    const dash = JSON.stringify(await (await fetch(`${relay.url}/api/dashboard/requests`)).json());
    assert.ok(dash.includes('PAPERCLIP_ADMIN_PASSWORD') && !dash.includes('"ct"') && !dash.includes('sealed'));

    // the browser: metadata, then reveal once with the fragment key
    const u = new URL(viewUrl);
    const meta = await (await fetch(`${relay.url}/api/view/${id}`)).json();
    assert.equal(meta.status, 'pending');
    assert.equal(meta.sealed, undefined);
    const form = await fetch(`${relay.url}/api/view/${id}/open`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' });
    assert.equal(form.status, 415);
    const open1 = await fetch(`${relay.url}/api/view/${id}/open`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(open1.status, 200);
    const { sealed, name } = await open1.json();
    assert.equal(await openFromLink(sealed, u.hash.slice(1), { id: sealed.n, name }), stored);
    const open2 = await fetch(`${relay.url}/api/view/${id}/open`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(open2.status, 410, 'burn after view');

    const st = await mcp.call('tools/call', { name: 'secret_status', arguments: { id } });
    assert.equal(st.result.structuredContent.requests[0].status, 'viewed');
    const again = await mcp.call('tools/call', { name: 'secret_status', arguments: { id } });
    assert.equal(again.result.structuredContent.requests[0].status, 'viewed', 'receipt kept after the state is gone');
    assert.ok(!JSON.stringify(relay.logs).includes(stored));

    // env reference source; refused outside the allowed dirs
    await fs.writeFile(path.join(dir, 'target', 'src.env'), "A=1\nTOKEN_X='dummy-ref-value'\n", { mode: 0o600 });
    const ref = await mcp.call('tools/call', { name: 'deliver_secret', arguments: { name: 'TOKEN_X', purpose: 'p', source: `env:${path.join(dir, 'target', 'src.env')}#TOKEN_X` } });
    assert.ok(!ref.result.isError);
    const rid = ref.result.structuredContent.id;
    const rs = await (await fetch(`${relay.url}/api/view/${rid}/open`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).json();
    assert.equal(await openFromLink(rs.sealed, new URL(ref.result.structuredContent.viewUrl).hash.slice(1), { id: rs.sealed.n, name: 'TOKEN_X' }), 'dummy-ref-value');
    const outside = await mcp.call('tools/call', { name: 'deliver_secret', arguments: { name: 'X', purpose: 'p', source: 'env:/etc/passwd#root' } });
    assert.equal(outside.result.isError, true);
    assert.ok(!mcp.raw.join('\n').includes('dummy-ref-value'));
  } finally {
    mcp.close();
    await relay.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('delivery expiry burns the ciphertext', async () => {
  let clock = Date.now();
  const relay = await startRelay({ now: () => clock });
  try {
    const { sealForLink, newFragmentKey } = await import('../web/seal.js');
    const key = newFragmentKey();
    const sealed = { ...(await sealForLink('dummy', key, { id: 'nnnnnnnnnnnnnnnnnnnnnn', name: 'D' })), n: 'nnnnnnnnnnnnnnnnnnnnnn' };
    const c = await (await fetch(`${relay.url}/api/daemon/deliveries`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'D', purpose: 'p', sealed, ttlSeconds: 60 }) })).json();
    clock += 61_000;
    const o = await fetch(`${relay.url}/api/view/${c.id}/open`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(o.status, 410);
    assert.equal((await o.json()).error, 'expired');
    // a delivery is not a request: it cannot be approved or redeemed
    assert.equal((await fetch(`${relay.url}/api/daemon/requests/${c.id}/redeem`, { method: 'POST', headers: { Authorization: `Bearer ${c.statusToken}` } })).status, 404);
  } finally {
    await relay.close();
  }
});
