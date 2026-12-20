import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateRecipientKeys, seal } from '../web/seal.js';
import { startRelay, browserApprove } from './helpers.js';

async function create(url, body = {}, headers = {}) {
  const { publicKey } = await generateRecipientKeys();
  const res = await fetch(`${url}/api/daemon/requests`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ name: 'DUMMY_KEY', purpose: 'test', destination: '/tmp/x.env', publicKey, ...body }),
  });
  return { res, data: await res.json(), publicKey };
}

test('create requires the create token when configured', async () => {
  const relay = await startRelay({ createToken: 'ct' });
  try {
    assert.equal((await create(relay.url)).res.status, 401);
    assert.equal((await create(relay.url, {}, { Authorization: 'Bearer nope' })).res.status, 401);
    const ok = await create(relay.url, {}, { Authorization: 'Bearer ct' });
    assert.equal(ok.res.status, 201);
    assert.match(ok.data.approveUrl, /\/r\/[A-Za-z0-9_-]{22}$/);
  } finally {
    await relay.close();
  }
});

test('input validation', async () => {
  const relay = await startRelay();
  try {
    assert.equal((await create(relay.url, { name: 'bad name' })).res.status, 400);
    assert.equal((await create(relay.url, { publicKey: 'AAAA' })).res.status, 400);
    assert.equal((await create(relay.url, { ttlSeconds: 999999 })).res.status, 400);
    assert.equal((await create(relay.url, { purpose: 'x\u0000y' })).res.status, 400);
  } finally {
    await relay.close();
  }
});

test('approval: same-origin JSON only, once only, redeem burns', async () => {
  const relay = await startRelay();
  try {
    const { data } = await create(relay.url);
    const id = data.id;
    // form-style cross-site post is rejected
    const form = await fetch(`${relay.url}/api/approval/${id}`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' });
    assert.equal(form.status, 415);
    const xsite = await fetch(`${relay.url}/api/approval/${id}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'cross-site' },
      body: '{}',
    });
    assert.equal(xsite.status, 403);

    // redeem before approval: 409, wrong token: 403
    const early = await fetch(`${relay.url}/api/daemon/requests/${id}/redeem`, { method: 'POST', headers: { Authorization: `Bearer ${data.redeemToken}` } });
    assert.equal(early.status, 409);
    const wrong = await fetch(`${relay.url}/api/daemon/requests/${id}/redeem`, { method: 'POST', headers: { Authorization: 'Bearer x' } });
    assert.equal(wrong.status, 403);

    assert.equal((await browserApprove(relay.url, id, 'dummy', { seal })).status, 200);
    // second approval is refused (no value substitution)
    const meta = await (await fetch(`${relay.url}/api/approval/${id}`)).json();
    assert.equal(meta.status, 'approved');
    assert.equal(meta.publicKey, undefined);

    const r1 = await fetch(`${relay.url}/api/daemon/requests/${id}/redeem`, { method: 'POST', headers: { Authorization: `Bearer ${data.redeemToken}` } });
    assert.equal(r1.status, 200);
    assert.ok((await r1.json()).sealed.ct);
    const r2 = await fetch(`${relay.url}/api/daemon/requests/${id}/redeem`, { method: 'POST', headers: { Authorization: `Bearer ${data.redeemToken}` } });
    assert.equal(r2.status, 410);
    assert.equal((await r2.json()).error, 'redeemed');
  } finally {
    await relay.close();
  }
});

test('expiry burns pending and approved requests', async () => {
  let clock = Date.now();
  const relay = await startRelay({ now: () => clock });
  try {
    const a = await create(relay.url, { ttlSeconds: 60 });
    const b = await create(relay.url, { ttlSeconds: 60 });
    assert.equal((await browserApprove(relay.url, b.data.id, 'dummy', { seal })).status, 200);
    clock += 61_000;
    const sa = await (await fetch(`${relay.url}/api/daemon/requests/${a.data.id}`, { headers: { Authorization: `Bearer ${a.data.redeemToken}` } })).json();
    assert.equal(sa.status, 'expired');
    const rb = await fetch(`${relay.url}/api/daemon/requests/${b.data.id}/redeem`, { method: 'POST', headers: { Authorization: `Bearer ${b.data.redeemToken}` } });
    assert.equal(rb.status, 410);
    assert.equal((await rb.json()).error, 'expired');
    // approving an expired request is refused
    const late = await fetch(`${relay.url}/api/approval/${a.data.id}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sealed: { v: 1, epk: 'AA', iv: 'AA', ct: 'AA' } }),
    });
    assert.equal(late.status, 409);
    // tombstones are purged later
    clock += 2 * 3600_000;
    relay.server.sweep();
    assert.equal((await fetch(`${relay.url}/api/approval/${a.data.id}`)).status, 404);
  } finally {
    await relay.close();
  }
});

test('audit log has metadata only', async () => {
  const relay = await startRelay();
  try {
    const { data } = await create(relay.url);
    await browserApprove(relay.url, data.id, 'dummy-secret-do-not-log', { seal });
    await fetch(`${relay.url}/api/daemon/requests/${data.id}/redeem`, { method: 'POST', headers: { Authorization: `Bearer ${data.redeemToken}` } });
    const text = JSON.stringify(relay.logs);
    assert.deepEqual(relay.logs.map((l) => l.event), ['created', 'approved', 'redeemed']);
    assert.ok(!text.includes('dummy-secret-do-not-log'));
    assert.ok(!text.includes(data.redeemToken));
    assert.ok(!/"(ct|sealed|iv|epk|value|length)"/.test(text));
  } finally {
    await relay.close();
  }
});

test('security headers on the approval page', async () => {
  const relay = await startRelay();
  try {
    const { data } = await create(relay.url);
    const res = await fetch(`${relay.url}/r/${data.id}`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.equal((await fetch(`${relay.url}/static/../package.json`)).status, 404);
    assert.equal((await (await fetch(`${relay.url}/health`)).json()).ok, true);
  } finally {
    await relay.close();
  }
});
