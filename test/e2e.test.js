// End-to-end: relay + daemon CLI process + simulated browser approval, dummy secrets only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { seal } from '../web/seal.js';
import { startRelay, browserApprove } from './helpers.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'secret4agent.js');
const DUMMY = 'sk-dummy-0123456789abcdef-not-a-real-key';

function runCli(args, env) {
  const child = spawn(process.execPath, [CLI, ...args], { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  let err = '';
  child.stdout.on('data', (d) => (out += d));
  child.stderr.on('data', (d) => (err += d));
  const done = new Promise((resolve) => child.on('close', (code) => resolve({ code, out, err })));
  return { child, done, out: () => out };
}

async function until(fn, ms = 5000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('timeout');
}

async function setup(relayOpts) {
  const relay = await startRelay({ createToken: 'test-create-token', ...relayOpts });
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 's4a-e2e-'));
  const target = path.join(dir, 'target');
  await fs.mkdir(target);
  const env = {
    S4A_RELAY: relay.url,
    S4A_CREATE_TOKEN: 'test-create-token',
    S4A_STATE_DIR: path.join(dir, 'state'),
    S4A_ALLOWED_DIRS: target,
    S4A_POLL_MS: '50',
  };
  return { relay, dir, target, env, cleanup: async () => { await relay.close(); await fs.rm(dir, { recursive: true, force: true }); } };
}

test('request --wait, approve in browser, delivered once into .env (0600, atomic, other lines kept)', async () => {
  const { relay, target, env, cleanup } = await setup();
  try {
    const envFile = path.join(target, 'app.env');
    await fs.writeFile(envFile, 'OTHER=keep\nDUMMY_API_KEY=old\n# comment\n', { mode: 0o644 });
    const run = runCli(['request', '--name', 'DUMMY_API_KEY', '--purpose', 'e2e test', '--dest', envFile, '--ttl', '120', '--wait'], env);
    const url = await until(() => /approve:\s+(\S+)/.exec(run.out())?.[1]);
    const id = new URL(url).pathname.split('/').pop();
    assert.match(run.out(), /fingerprint: [0-9a-f]{4} /);

    const st = await fs.stat(path.join(env.S4A_STATE_DIR, `${id}.json`));
    assert.equal(st.mode & 0o777, 0o600);

    assert.equal((await browserApprove(relay.url, url, DUMMY, { seal })).status, 200);
    const { code, out, err } = await run.done;
    assert.equal(code, 0, err);
    assert.match(out, /^delivered DUMMY_API_KEY -> .*app\.env at \d{4}-\d\d-\d\dT/m);
    assert.ok(!out.includes(DUMMY) && !err.includes(DUMMY), 'value must never be printed');
    assert.ok(!/length|sha|hash/i.test(out.split('\n').filter((l) => l.startsWith('delivered')).join('')));

    assert.equal(await fs.readFile(envFile, 'utf8'), `OTHER=keep\nDUMMY_API_KEY=${DUMMY}\n# comment\n`);
    assert.equal((await fs.stat(envFile)).mode & 0o777, 0o600);
    assert.deepEqual((await fs.readdir(target)).sort(), ['app.env'], 'no temp files left');
    assert.deepEqual(await fs.readdir(env.S4A_STATE_DIR), ['receipts'], 'state (private key) removed after delivery');
    const receipt = JSON.parse(await fs.readFile(path.join(env.S4A_STATE_DIR, 'receipts', `${id}.json`), 'utf8'));
    assert.deepEqual(Object.keys(receipt).sort(), ['at', 'destination', 'id', 'name', 'status']);
    assert.equal(receipt.status, 'delivered');

    // burned on the relay: a second redeem attempt is impossible
    const again = await fetch(`${relay.url}/api/approval/${id}`, { headers: { 'X-Approval-Token': new URL(url).searchParams.get('t') } });
    assert.equal((await again.json()).status, 'redeemed');
    assert.ok(!JSON.stringify(relay.logs).includes(DUMMY));
  } finally {
    await cleanup();
  }
});

test('routine mode: request now, redeem pass later', async () => {
  const { relay, target, env, cleanup } = await setup();
  try {
    const envFile = path.join(target, 'new.env');
    const created = await runCli(['request', '--name', 'DUMMY_TOKEN', '--purpose', 'routine', '--dest', envFile, '--json'], env).done;
    assert.equal(created.code, 0, created.err);
    const { id, approveUrl } = JSON.parse(created.out);

    const pass1 = await runCli(['redeem'], env).done;
    assert.equal(pass1.out, '', 'nothing to report while pending');

    await browserApprove(relay.url, approveUrl, DUMMY, { seal });
    const pass2 = await runCli(['redeem', '--json'], env).done;
    const receipt = JSON.parse(pass2.out);
    assert.deepEqual(Object.keys(receipt).sort(), ['deliveredAt', 'destination', 'id', 'name', 'status']);
    assert.equal(receipt.status, 'delivered');
    assert.equal(await fs.readFile(envFile, 'utf8'), `DUMMY_TOKEN=${DUMMY}\n`);

    const pass3 = await runCli(['redeem'], env).done;
    assert.equal(pass3.out, '', 'state is gone, nothing redeemed twice');
  } finally {
    await cleanup();
  }
});

test('expiry: daemon reports expired, writes nothing', async () => {
  let clock = Date.now();
  const { relay, target, env, cleanup } = await setup({ now: () => clock });
  try {
    const envFile = path.join(target, 'x.env');
    const run = runCli(['request', '--name', 'DUMMY_X', '--purpose', 'expiry', '--dest', envFile, '--ttl', '30', '--wait'], env);
    await until(() => /approve:/.test(run.out()));
    clock += 31_000;
    const { code, out } = await run.done;
    assert.equal(code, 1);
    assert.match(out, /^expired DUMMY_X/m);
    await assert.rejects(fs.stat(envFile));
    void relay;
  } finally {
    await cleanup();
  }
});

test('decline: daemon reports declined, writes nothing', async () => {
  const { relay, target, env, cleanup } = await setup();
  try {
    const envFile = path.join(target, 'x.env');
    const run = runCli(['request', '--name', 'DUMMY_X', '--purpose', 'decline', '--dest', envFile, '--wait'], env);
    const url = await until(() => /approve:\s+(\S+)/.exec(run.out())?.[1]);
    const u = new URL(url);
    const res = await fetch(`${relay.url}/api/approval/${u.pathname.split('/').pop()}/decline`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Approval-Token': u.searchParams.get('t') },
      body: '{}',
    });
    assert.equal(res.status, 200);
    const { code, out } = await run.done;
    assert.equal(code, 1);
    assert.match(out, /^declined DUMMY_X/m);
    await assert.rejects(fs.stat(envFile));
  } finally {
    await cleanup();
  }
});

test('destination policy: outside S4A_ALLOWED_DIRS and symlinks are refused', async () => {
  const { target, dir, env, cleanup } = await setup();
  try {
    const outside = await runCli(['request', '--name', 'DUMMY_X', '--purpose', 'p', '--dest', path.join(dir, 'outside.env')], env).done;
    assert.equal(outside.code, 1);
    assert.match(outside.err, /not allowed/);
    const traversal = await runCli(['request', '--name', 'DUMMY_X', '--purpose', 'p', '--dest', path.join(target, '..', 'x.env')], env).done;
    assert.equal(traversal.code, 1);
    await fs.symlink(path.join(dir, 'elsewhere.env'), path.join(target, 'link.env'));
    const link = await runCli(['request', '--name', 'DUMMY_X', '--purpose', 'p', '--dest', path.join(target, 'link.env')], env).done;
    assert.equal(link.code, 1);
    assert.match(link.err, /not a regular file/);
  } finally {
    await cleanup();
  }
});

test('missing create token is refused by the relay', async () => {
  const { target, env, cleanup } = await setup();
  try {
    const r = await runCli(['request', '--name', 'DUMMY_X', '--purpose', 'p', '--dest', path.join(target, 'x.env')], { ...env, S4A_CREATE_TOKEN: '' }).done;
    assert.equal(r.code, 1);
    assert.match(r.err, /401/);
  } finally {
    await cleanup();
  }
});
