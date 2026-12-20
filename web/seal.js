// Shared crypto for secret4agent (browser and Node >= 20, WebCrypto only).
//
// Scheme "secret4agent-v1":
//   - The daemon owns an ephemeral ECDH P-256 key pair per request.
//   - The browser generates its own ephemeral ECDH P-256 key pair, derives a
//     shared secret with the daemon's public key, runs HKDF-SHA-256
//     (salt = request id, info = scheme) and encrypts with AES-256-GCM.
//   - Additional authenticated data binds the ciphertext to the request id,
//     the secret name and the destination, so it cannot be replayed into
//     another request.
//   - The plaintext is padded to 256-byte blocks so the relay does not learn
//     the exact length of the value.

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const SCHEME = 'secret4agent-v1';
export const MAX_VALUE_BYTES = 8192;
const PAD_BLOCK = 256;
const CURVE = { name: 'ECDH', namedCurve: 'P-256' };

export function toB64u(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64u(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('invalid base64url');
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function additionalData({ id, name, destination }) {
  return encoder.encode(JSON.stringify([SCHEME, id, name, destination]));
}

function pad(valueBytes) {
  const total = Math.ceil((valueBytes.length + 4) / PAD_BLOCK) * PAD_BLOCK;
  const out = new Uint8Array(total);
  new DataView(out.buffer).setUint32(0, valueBytes.length);
  out.set(valueBytes, 4);
  return out;
}

function unpad(padded) {
  if (padded.length < 4 || padded.length % PAD_BLOCK !== 0) throw new Error('invalid padding');
  const len = new DataView(padded.buffer, padded.byteOffset, padded.byteLength).getUint32(0);
  if (len > padded.length - 4) throw new Error('invalid padding');
  return padded.subarray(4, 4 + len);
}

async function deriveAesKey(privateKey, publicKey, id, usage) {
  const bits = await subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const hkdfKey = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(id), info: encoder.encode(SCHEME) },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

export function importPublicKey(rawB64u) {
  const raw = fromB64u(rawB64u);
  if (raw.length !== 65 || raw[0] !== 0x04) throw new Error('invalid public key');
  return subtle.importKey('raw', raw, CURVE, false, []);
}

/** Generates the recipient (daemon) key pair. */
export async function generateRecipientKeys() {
  const pair = await subtle.generateKey(CURVE, true, ['deriveBits']);
  const publicKey = toB64u(await subtle.exportKey('raw', pair.publicKey));
  const privateJwk = await subtle.exportKey('jwk', pair.privateKey);
  return { publicKey, privateJwk };
}

export function importPrivateJwk(jwk) {
  return subtle.importKey('jwk', jwk, CURVE, false, ['deriveBits']);
}

/** Short, human-comparable fingerprint of a public key (shown in CLI and approval page). */
export async function fingerprint(publicKeyB64u) {
  const digest = new Uint8Array(await subtle.digest('SHA-256', fromB64u(publicKeyB64u)));
  const hex = Array.from(digest.slice(0, 8), (b) => b.toString(16).padStart(2, '0')).join('');
  return hex.match(/.{4}/g).join(' ');
}

/** Encrypts a value for the recipient public key. Runs in the browser. */
export async function seal(value, recipientPublicKey, meta) {
  if (typeof value !== 'string' || value.length === 0) throw new Error('empty value');
  const valueBytes = encoder.encode(value);
  if (valueBytes.length > MAX_VALUE_BYTES) throw new Error('value too long');
  const plaintext = pad(valueBytes);
  valueBytes.fill(0);
  const recipient = await importPublicKey(recipientPublicKey);
  const ephemeral = await subtle.generateKey(CURVE, false, ['deriveBits']);
  const key = await deriveAesKey(ephemeral.privateKey, recipient, meta.id, 'encrypt');
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: additionalData(meta) }, key, plaintext);
  plaintext.fill(0);
  return {
    v: 1,
    epk: toB64u(await subtle.exportKey('raw', ephemeral.publicKey)),
    iv: toB64u(iv),
    ct: toB64u(ct),
  };
}

/** Decrypts a sealed value with the recipient private key. Runs in the daemon. */
export async function open(sealed, privateKey, meta) {
  if (!sealed || sealed.v !== 1) throw new Error('unsupported sealed format');
  const senderKey = await importPublicKey(sealed.epk);
  const key = await deriveAesKey(privateKey, senderKey, meta.id, 'decrypt');
  const padded = new Uint8Array(
    await subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64u(sealed.iv), additionalData: additionalData(meta) },
      key,
      fromB64u(sealed.ct),
    ),
  );
  const value = decoder.decode(unpad(padded));
  padded.fill(0);
  return value;
}

// ---- deliveries (agent -> human): symmetric key that only exists in the link fragment ----

export const DELIVERY_SCHEME = 'secret4agent-v1-delivery';

function deliveryData({ id, name }) {
  return encoder.encode(JSON.stringify([DELIVERY_SCHEME, id, name]));
}

/** Random 256-bit key, base64url, for the link fragment. */
export function newFragmentKey() {
  return toB64u(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

async function importFragmentKey(keyB64u, usage) {
  const raw = fromB64u(keyB64u);
  if (raw.length !== 32) throw new Error('invalid key');
  return subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [usage]);
}

/** Daemon side: encrypt a value for a delivery. `meta.id` is a client-chosen nonce id bound into the AAD. */
export async function sealForLink(value, keyB64u, meta) {
  if (typeof value !== 'string' || value.length === 0) throw new Error('empty value');
  const valueBytes = encoder.encode(value);
  if (valueBytes.length > MAX_VALUE_BYTES) throw new Error('value too long');
  const plaintext = pad(valueBytes);
  valueBytes.fill(0);
  const key = await importFragmentKey(keyB64u, 'encrypt');
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: deliveryData(meta) }, key, plaintext);
  plaintext.fill(0);
  return { v: 1, iv: toB64u(iv), ct: toB64u(ct) };
}

/** Browser side: decrypt with the key from the fragment. */
export async function openFromLink(sealed, keyB64u, meta) {
  if (!sealed || sealed.v !== 1) throw new Error('unsupported sealed format');
  const key = await importFragmentKey(keyB64u, 'decrypt');
  const padded = new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv: fromB64u(sealed.iv), additionalData: deliveryData(meta) }, key, fromB64u(sealed.ct)),
  );
  const value = decoder.decode(unpad(padded));
  padded.fill(0);
  return value;
}
