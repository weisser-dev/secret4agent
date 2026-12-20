// Agent-side daemon logic: creates requests with an ephemeral key pair, keeps
// the private key in a local 0600 state file, redeems exactly once, decrypts
// locally and writes the destination. Only receipts leave this module.

import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { generateRecipientKeys, importPrivateJwk, open, fingerprint, newFragmentKey, sealForLink, toB64u } from '../web/seal.js';
import { randomInt, randomBytes } from 'node:crypto';
import { writeEnvVar } from './envfile.js';
import { NAME_RE } from './relay.js';

export class DaemonError extends Error {}

export function defaultStateDir() {
  return process.env.S4A_STATE_DIR || path.join(os.homedir(), '.secret4agent');
}

export function allowedDirs() {
  const raw = process.env.S4A_ALLOWED_DIRS;
  return raw ? raw.split(':').filter(Boolean) : [process.cwd()];
}

function within(child, parent) {
  const rel = path.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/** Destination policy: the agent proposes, the daemon decides. */
export async function checkDestination(dest, allowed = allowedDirs()) {
  const abs = path.resolve(dest);
  let parentReal;
  try {
    parentReal = await fs.realpath(path.dirname(abs));
  } catch {
    throw new DaemonError(`destination directory does not exist: ${path.dirname(abs)}`);
  }
  const roots = await Promise.all(allowed.map((d) => fs.realpath(path.resolve(d)).catch(() => null)));
  if (!roots.some((root) => root && within(parentReal, root))) {
    throw new DaemonError(`destination not allowed by S4A_ALLOWED_DIRS: ${abs}`);
  }
  try {
    const st = await fs.lstat(abs);
    if (!st.isFile()) throw new DaemonError(`destination exists and is not a regular file: ${abs}`);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  return path.join(parentReal, path.basename(abs));
}

async function api(relay, method, urlPath, { token, body } = {}) {
  const headers = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(new URL(urlPath, relay.replace(/\/*$/, '/')), {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function saveState(stateDir, state) {
  await fs.mkdir(stateDir, { recursive: true, mode: 0o700 });
  await fs.chmod(stateDir, 0o700);
  const file = path.join(stateDir, `${state.id}.json`);
  const tmp = `${file}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(state, null, 2), { mode: 0o600, flag: 'w' });
  await fs.rename(tmp, file);
  return file;
}

export async function loadStates(stateDir = defaultStateDir(), ids = []) {
  let files;
  try {
    files = (await fs.readdir(stateDir)).filter((f) => f.endsWith('.json'));
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
  const states = [];
  for (const f of files) {
    const id = f.slice(0, -5);
    if (ids.length && !ids.includes(id)) continue;
    states.push(JSON.parse(await fs.readFile(path.join(stateDir, f), 'utf8')));
  }
  return states;
}

// Receipts: metadata only (id, name, destination, status, time). Never value, length or hash.
async function writeReceipt(stateDir, res) {
  const dir = path.join(stateDir, 'receipts');
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const prev = await readReceipt(res.id, stateDir);
  if (prev && prev.status === 'delivered') return; // a concurrent checker must not overwrite a delivery
  const receipt = { id: res.id, name: res.name, destination: res.destination, status: res.status, at: res.deliveredAt || new Date().toISOString() };
  if (res.error) receipt.error = res.error;
  await fs.writeFile(path.join(dir, `${res.id}.json`), JSON.stringify(receipt), { mode: 0o600 });
}

export async function readReceipt(id, stateDir = defaultStateDir()) {
  if (!/^[A-Za-z0-9_-]{22}$/.test(id)) return null;
  try {
    return JSON.parse(await fs.readFile(path.join(stateDir, 'receipts', `${id}.json`), 'utf8'));
  } catch {
    return null;
  }
}

/** Create token from S4A_CREATE_TOKEN or the file named by S4A_CREATE_TOKEN_FILE. */
export async function createTokenFromEnv() {
  if (process.env.S4A_CREATE_TOKEN) return process.env.S4A_CREATE_TOKEN;
  if (process.env.S4A_CREATE_TOKEN_FILE) return (await fs.readFile(process.env.S4A_CREATE_TOKEN_FILE, 'utf8')).trim();
  return '';
}

async function dropState(stateDir, id) {
  await fs.rm(path.join(stateDir, `${id}.json`), { force: true });
}

/**
 * Creates a request on the relay. Returns public information only
 * (approval link, fingerprint, expiry); the private key stays in the state file.
 */
export async function createRequest({ relay, createToken, name, purpose, dest, ttlSeconds, requester, hostLabel, stateDir = defaultStateDir(), allowed }) {
  if (!relay) throw new DaemonError('relay URL missing (--relay or S4A_RELAY)');
  if (!NAME_RE.test(name || '')) throw new DaemonError('invalid secret name (letters, digits, underscore)');
  if (!purpose) throw new DaemonError('purpose missing');
  if (!dest) throw new DaemonError('destination missing');
  const destPath = await checkDestination(dest, allowed);
  const destination = hostLabel ? `${hostLabel}:${destPath}` : destPath;
  const { publicKey, privateJwk } = await generateRecipientKeys();
  const { status, data } = await api(relay, 'POST', 'api/daemon/requests', {
    token: createToken,
    body: { name, purpose, destination, requester: requester || 'agent', publicKey, ttlSeconds },
  });
  if (status !== 201) throw new DaemonError(`relay refused the request: ${status} ${data.error || ''}`.trim());
  const state = {
    v: 1,
    id: data.id,
    relay,
    name,
    purpose,
    destination,
    destPath,
    redeemToken: data.redeemToken,
    privateJwk,
    approveUrl: data.approveUrl,
    expiresAt: data.expiresAt,
    createdAt: new Date().toISOString(),
  };
  await saveState(stateDir, state);
  return { id: data.id, name, destination, approveUrl: data.approveUrl, expiresAt: data.expiresAt, fingerprint: await fingerprint(publicKey) };
}

/**
 * Checks one request once. If approved: redeem (burns it on the relay),
 * decrypt, write, delete the local state. Returns a receipt-style result.
 */
export async function checkOnce(state, opts = {}) {
  const res = await checkOnceInner(state, opts);
  if (FINAL.has(res.status) || (res.status === 'error' && /^redeemed/.test(res.error || ''))) {
    await writeReceipt(opts.stateDir || defaultStateDir(), res);
  }
  return res;
}

async function checkOnceInner(state, { stateDir = defaultStateDir(), allowed } = {}) {
  const base = { id: state.id, name: state.name, destination: state.destination };
  const s = await api(state.relay, 'GET', `api/daemon/requests/${state.id}`, { token: state.redeemToken });
  if (s.status === 404) {
    await dropState(stateDir, state.id);
    return { ...base, status: 'gone' };
  }
  if (s.status !== 200) return { ...base, status: 'error', error: `status ${s.status}` };
  const status = s.data.status;
  if (status === 'pending') return { ...base, status };
  if (status !== 'approved') {
    await dropState(stateDir, state.id);
    return { ...base, status };
  }

  // Re-check the policy right before writing (the filesystem may have changed).
  const destPath = await checkDestination(state.destPath, allowed);
  const r = await api(state.relay, 'POST', `api/daemon/requests/${state.id}/redeem`, { token: state.redeemToken });
  if (r.status !== 200) {
    if (r.status === 410 || r.status === 404) await dropState(stateDir, state.id);
    return { ...base, status: r.data.error || 'error', error: `redeem ${r.status}` };
  }
  let value;
  try {
    const key = await importPrivateJwk(state.privateJwk);
    value = await open(r.data.sealed, key, { id: state.id, name: state.name, destination: state.destination });
  } catch {
    await dropState(stateDir, state.id);
    return { ...base, status: 'error', error: 'redeemed but decryption failed (ciphertext burned, request a new one)' };
  }
  try {
    await writeEnvVar(destPath, state.name, value);
  } catch (err) {
    await dropState(stateDir, state.id);
    return { ...base, status: 'error', error: `redeemed but writing the destination failed (${err.code || err.message}), request a new one` };
  } finally {
    value = null;
  }
  await dropState(stateDir, state.id);
  return { ...base, status: 'delivered', deliveredAt: new Date().toISOString() };
}

const FINAL = new Set(['delivered', 'declined', 'revoked', 'expired', 'gone', 'redeemed']);

/** Polls until every given request is final. Calls onResult for each final result. */
export async function waitAll(states, { intervalMs = 3000, timeoutMs = 0, onResult = () => {}, ...opts } = {}) {
  let open = [...states];
  const deadline = timeoutMs ? Date.now() + timeoutMs : Infinity;
  const results = [];
  while (open.length) {
    const next = [];
    for (const st of open) {
      let res;
      try {
        res = await checkOnce(st, opts);
      } catch (err) {
        res = { id: st.id, name: st.name, destination: st.destination, status: 'error', error: err.message };
        if (err instanceof DaemonError) {
          // Policy errors are final; the request stays on the relay and expires.
          results.push(res);
          onResult(res);
          continue;
        }
      }
      if (FINAL.has(res.status) || (res.status === 'error' && res.error && res.error.startsWith('redeemed'))) {
        results.push(res);
        onResult(res);
      } else {
        next.push(st);
      }
    }
    open = next;
    if (!open.length) break;
    if (Date.now() >= deadline) {
      for (const st of open) results.push({ id: st.id, name: st.name, destination: st.destination, status: 'waiting_timeout' });
      break;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return results;
}

/** Status without redeeming: what an agent may see (never the value). */
export async function peekStatus(state) {
  const s = await api(state.relay, 'GET', `api/daemon/requests/${state.id}`, { token: state.redeemToken });
  if (s.status === 404) return 'gone';
  if (s.status !== 200) return 'unknown';
  return s.data.status;
}

// ---- deliveries: agent -> human ----------------------------------------------------------------
// The daemon creates or reads the value locally, seals it with a random key that only goes into the
// link's fragment, and uploads the ciphertext. The value is in daemon memory for that moment only;
// it never goes to the agent (the tool result has the link and metadata only).

const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.+=@%';

export function generatePassword(length = 32) {
  if (!Number.isInteger(length) || length < 16 || length > 256) throw new DaemonError('length must be 16..256');
  let out = '';
  for (let i = 0; i < length; i++) out += PASSWORD_ALPHABET[randomInt(PASSWORD_ALPHABET.length)];
  return out;
}

/** Reads KEY from a local .env file (source "env:/path/file.env#KEY"); the file must be in the allowed dirs. */
export async function readEnvRef(ref, allowed) {
  const m = /^env:(\/[^#]+)#([A-Za-z_][A-Za-z0-9_]{0,127})$/.exec(ref || '');
  if (!m) throw new DaemonError('source must be "generate" or "env:/absolute/path.env#KEY"');
  const file = await checkDestination(m[1], allowed);
  let text;
  try {
    text = await fs.readFile(file, 'utf8');
  } catch {
    throw new DaemonError(`cannot read ${file}`);
  }
  const re = new RegExp(`^\\s*(?:export\\s+)?${m[2]}\\s*=(.*)$`);
  for (const line of text.split('\n')) {
    const hit = re.exec(line);
    if (!hit) continue;
    let v = hit[1].trim();
    if ((v.startsWith("'") && v.endsWith("'")) || (v.startsWith('"') && v.endsWith('"'))) v = v.slice(1, -1);
    if (!v) break;
    return v;
  }
  throw new DaemonError(`${m[2]} not found or empty in ${file}`);
}

function deliveriesDir(stateDir) {
  return path.join(stateDir, 'deliveries');
}

export async function deliverSecret({ relay, createToken, name, purpose, source = 'generate', length, destination, ttlSeconds, requester, stateDir = defaultStateDir(), allowed }) {
  if (!relay) throw new DaemonError('relay URL missing (S4A_RELAY)');
  if (!NAME_RE.test(name || '')) throw new DaemonError('invalid secret name (letters, digits, underscore)');
  if (!purpose) throw new DaemonError('purpose missing');
  let value;
  let wroteTo = null;
  if (source === 'generate') {
    value = generatePassword(length ?? 32);
    if (destination) {
      const destPath = await checkDestination(destination, allowed);
      await writeEnvVar(destPath, name, value);
      wroteTo = destPath;
    }
  } else {
    if (destination) throw new DaemonError('destination is only supported with source "generate"');
    value = await readEnvRef(source, allowed);
  }
  const key = newFragmentKey();
  const n = toB64u(randomBytes(16));
  const sealed = { ...(await sealForLink(value, key, { id: n, name })), n };
  value = null;
  const { status, data } = await api(relay, 'POST', 'api/daemon/deliveries', {
    token: createToken,
    body: { name, purpose, requester: requester || 'agent', sealed, ttlSeconds },
  });
  if (status !== 201) throw new DaemonError(`relay refused the delivery: ${status} ${data.error || ''}`.trim());
  const state = { v: 1, kind: 'delivery', id: data.id, relay, name, purpose, destination: 'human', redeemToken: data.statusToken, expiresAt: data.expiresAt, wroteTo };
  const dir = deliveriesDir(stateDir);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await fs.writeFile(path.join(dir, `${data.id}.json`), JSON.stringify(state), { mode: 0o600 });
  return { id: data.id, name, viewUrl: `${data.viewUrl}#${key}`, expiresAt: data.expiresAt, source: source === 'generate' ? 'generate' : 'env-ref', wroteTo };
}

/** Status of deliveries (pending, viewed, expired, revoked); final ones become receipts. */
export async function deliveryStatuses(stateDir = defaultStateDir(), ids = []) {
  const dir = deliveriesDir(stateDir);
  const files = (await fs.readdir(dir).catch(() => [])).filter((f) => f.endsWith('.json'));
  const rows = [];
  for (const f of files) {
    const st = JSON.parse(await fs.readFile(path.join(dir, f), 'utf8'));
    if (ids.length && !ids.includes(st.id)) continue;
    const status = await peekStatus(st);
    const row = { id: st.id, name: st.name, destination: 'human', status, expiresAt: st.expiresAt };
    if (!['pending', 'unknown'].includes(status)) {
      await writeReceipt(stateDir, { ...row, status: status === 'gone' ? 'expired' : status });
      await fs.rm(path.join(dir, f), { force: true });
    }
    rows.push(row);
  }
  return rows;
}
