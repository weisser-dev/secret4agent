import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateRecipientKeys, importPrivateJwk, seal, open, fingerprint, fromB64u } from '../web/seal.js';

const meta = { id: 'AAAAAAAAAAAAAAAAAAAAAA', name: 'DUMMY_KEY', destination: '/tmp/x.env' };

test('seal/open round trip', async () => {
  const { publicKey, privateJwk } = await generateRecipientKeys();
  const sealed = await seal('dummy-value-123', publicKey, meta);
  assert.equal(await open(sealed, await importPrivateJwk(privateJwk), meta), 'dummy-value-123');
});

test('ciphertext length hides the value length (256-byte blocks)', async () => {
  const { publicKey } = await generateRecipientKeys();
  const a = await seal('a', publicKey, meta);
  const b = await seal('x'.repeat(200), publicKey, meta);
  assert.equal(fromB64u(a.ct).length, fromB64u(b.ct).length);
});

test('ciphertext is bound to id, name and destination', async () => {
  const { publicKey, privateJwk } = await generateRecipientKeys();
  const key = await importPrivateJwk(privateJwk);
  const sealed = await seal('v', publicKey, meta);
  await assert.rejects(open(sealed, key, { ...meta, destination: '/tmp/other.env' }));
  await assert.rejects(open(sealed, key, { ...meta, name: 'OTHER' }));
  await assert.rejects(open(sealed, key, { ...meta, id: 'BBBBBBBBBBBBBBBBBBBBBB' }));
});

test('wrong private key cannot open', async () => {
  const a = await generateRecipientKeys();
  const b = await generateRecipientKeys();
  const sealed = await seal('v', a.publicKey, meta);
  await assert.rejects(open(sealed, await importPrivateJwk(b.privateJwk), meta));
});

test('fingerprint is stable and short', async () => {
  const { publicKey } = await generateRecipientKeys();
  const fp = await fingerprint(publicKey);
  assert.match(fp, /^[0-9a-f]{4}( [0-9a-f]{4}){3}$/);
  assert.equal(fp, await fingerprint(publicKey));
});
