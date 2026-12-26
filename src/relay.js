// Zero-knowledge relay: stores request metadata and ciphertext in memory only,
// burns ciphertext after the single redemption or on expiry. Never logs bodies.

import http from 'node:http';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fromB64u, MAX_VALUE_BYTES } from '../web/seal.js';
import { VERSION } from './version.js';

const WEB_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'web');
const STATIC_FILES = {
  'approve.js': 'text/javascript; charset=utf-8',
  'dashboard.js': 'text/javascript; charset=utf-8',
  'view.js': 'text/javascript; charset=utf-8',
  'seal.js': 'text/javascript; charset=utf-8',
  'mask.js': 'text/javascript; charset=utf-8',
  'i18n.js': 'text/javascript; charset=utf-8',
  'style.css': 'text/css; charset=utf-8',
};
const MAX_BODY = 32 * 1024;
const MAX_CT_CHARS = Math.ceil(((Math.ceil((MAX_VALUE_BYTES + 4) / 256) * 256 + 16) * 4) / 3);
const TOMBSTONE_MS = 60 * 60 * 1000;

export const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const ID_RE = /^[A-Za-z0-9_-]{22}$/;

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'Cache-Control': 'no-store',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
};

const hashToken = (token) => createHash('sha256').update(String(token)).digest();
const newId = () => randomBytes(16).toString('base64url');

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function validString(value, max) {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= max && !/[\u0000-\u001f\u007f]/.test(value);
}

function validB64u(value, maxChars) {
  return typeof value === 'string' && value.length > 0 && value.length <= maxChars && /^[A-Za-z0-9_-]+$/.test(value);
}

/**
 * @param {object} opts
 * @param {string} [opts.publicUrl] base URL used for approval links
 * @param {string} [opts.createToken] if set, creating requests needs `Authorization: Bearer <token>`
 * @param {number} [opts.defaultTtl] seconds
 * @param {number} [opts.maxTtl] seconds
 * @param {number} [opts.maxPending]
 * @param {() => number} [opts.now] clock (ms), for tests
 * @param {(event: object) => void} [opts.log] metadata-only audit log
 */
export function createRelay(opts = {}) {
  const publicUrl = (opts.publicUrl || 'http://localhost:8080').replace(/\/+$/, '');
  const createToken = opts.createToken || '';
  const defaultTtl = opts.defaultTtl ?? 900;
  const maxTtl = opts.maxTtl ?? 24 * 3600;
  const maxPending = opts.maxPending ?? 100;
  const now = opts.now || Date.now;
  const log = opts.log || ((event) => console.log(JSON.stringify({ t: new Date(now()).toISOString(), ...event })));

  /** @type {Map<string, any>} */
  const requests = new Map();

  function audit(event, r, extra = {}) {
    // Metadata only: never values, ciphertexts, lengths, hashes or tokens.
    log({ event, id: r.id, name: r.name, destination: r.destination, ...extra });
  }

  function sweep() {
    const t = now();
    for (const r of requests.values()) {
      if ((r.status === 'pending' || r.status === 'approved') && t >= r.expiresAt) {
        finish(r, 'expired');
        audit('expired', r);
      }
      if (r.status !== 'pending' && r.status !== 'approved' && t >= r.purgeAt) requests.delete(r.id);
    }
  }

  function finish(r, status) {
    r.status = status;
    r.sealed = null;
    r.purgeAt = Math.max(now(), r.expiresAt) + TOMBSTONE_MS;
  }

  // kind: 'request' (human -> agent) or 'delivery' (agent -> human); undefined accepts both.
  function get(id, kind) {
    sweep();
    if (!ID_RE.test(id)) throw new HttpError(404, 'not_found');
    const r = requests.get(id);
    if (!r || (kind && r.kind !== kind)) throw new HttpError(404, 'not_found');
    return r;
  }

  function bearer(req) {
    const m = /^Bearer\s+(\S+)$/.exec(req.headers.authorization || '');
    return m ? m[1] : '';
  }

  // The approval token travels in the link's query (?t=, so it survives a login redirect in front of the relay;
  // the relay never logs URLs, keep proxy logs without query strings) and the page sends it as a header. Without it nobody can read the request's public key or submit a value, so a dashboard or a
  // guessed id is not enough to approve.
  function requireApprovalToken(req, r) {
    const presented = hashToken(req.headers['x-approval-token'] || '');
    if (!timingSafeEqual(presented, r.approvalTokenHash)) throw new HttpError(403, 'forbidden');
  }

  function requireRedeemToken(req, r) {
    const presented = hashToken(bearer(req));
    if (!timingSafeEqual(presented, r.redeemTokenHash)) throw new HttpError(403, 'forbidden');
  }

  // Browser endpoints only accept same-origin JSON posts (forces a CORS preflight that we never answer).
  function requireSameOriginJson(req) {
    if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) throw new HttpError(415, 'json_required');
    const site = req.headers['sec-fetch-site'];
    if (site && site !== 'same-origin') throw new HttpError(403, 'cross_site');
  }

  async function readJson(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY) throw new HttpError(413, 'too_large');
      chunks.push(chunk);
    }
    try {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('not an object');
      return body;
    } catch {
      throw new HttpError(400, 'invalid_json');
    }
  }

  function publicView(r) {
    return {
      id: r.id,
      name: r.name,
      purpose: r.purpose,
      destination: r.destination,
      requester: r.requester,
      publicKey: r.status === 'pending' ? r.publicKey : undefined,
      status: r.status,
      createdAt: new Date(r.createdAt).toISOString(),
      expiresAt: new Date(r.expiresAt).toISOString(),
    };
  }

  // ---- handlers ----

  function requireCreateToken(req) {
    if (!createToken) return;
    if (!timingSafeEqual(hashToken(bearer(req)), hashToken(createToken))) throw new HttpError(401, 'unauthorized');
  }

  function openCount() {
    return [...requests.values()].filter((r) => r.status === 'pending' || r.status === 'approved').length;
  }

  async function createRequest(req) {
    requireCreateToken(req);
    const body = await readJson(req);
    const { name, purpose, destination, publicKey } = body;
    const requester = body.requester ?? 'agent';
    if (!NAME_RE.test(name || '')) throw new HttpError(400, 'invalid_name');
    if (!validString(purpose, 500)) throw new HttpError(400, 'invalid_purpose');
    if (!validString(destination, 500)) throw new HttpError(400, 'invalid_destination');
    if (!validString(requester, 100)) throw new HttpError(400, 'invalid_requester');
    let raw;
    try {
      raw = fromB64u(publicKey);
    } catch {
      raw = null;
    }
    if (!raw || raw.length !== 65 || raw[0] !== 0x04) throw new HttpError(400, 'invalid_public_key');
    const ttl = body.ttlSeconds === undefined ? defaultTtl : Number(body.ttlSeconds);
    if (!Number.isInteger(ttl) || ttl < 30 || ttl > maxTtl) throw new HttpError(400, 'invalid_ttl');
    sweep();
    if (openCount() >= maxPending) throw new HttpError(429, 'too_many_pending');

    const id = newId();
    const redeemToken = randomBytes(32).toString('base64url');
    const approvalToken = randomBytes(24).toString('base64url');
    const t = now();
    const r = {
      id,
      kind: 'request',
      name,
      purpose: purpose.trim(),
      destination: destination.trim(),
      requester: requester.trim(),
      publicKey,
      redeemTokenHash: hashToken(redeemToken),
      approvalTokenHash: hashToken(approvalToken),
      status: 'pending',
      createdAt: t,
      expiresAt: t + ttl * 1000,
      purgeAt: 0,
      sealed: null,
    };
    requests.set(id, r);
    audit('created', r, { requester: r.requester, ttl });
    return [201, { id, redeemToken, approveUrl: `${publicUrl}/r/${id}?t=${approvalToken}`, expiresAt: new Date(r.expiresAt).toISOString() }];
  }

  function daemonStatus(req, id) {
    const r = get(id);
    requireRedeemToken(req, r);
    return [200, { id, status: r.status, expiresAt: new Date(r.expiresAt).toISOString() }];
  }

  function redeem(req, id) {
    const r = get(id, 'request');
    requireRedeemToken(req, r);
    if (r.status !== 'approved') throw new HttpError(r.status === 'pending' ? 409 : 410, r.status);
    const sealed = r.sealed;
    finish(r, 'redeemed');
    audit('redeemed', r);
    return [200, { id, name: r.name, destination: r.destination, sealed }];
  }

  async function approve(req, id) {
    requireSameOriginJson(req);
    const r = get(id, 'request');
    requireApprovalToken(req, r);
    const body = await readJson(req);
    if (r.status !== 'pending') throw new HttpError(409, r.status);
    const s = body.sealed;
    if (!s || s.v !== 1 || !validB64u(s.epk, 100) || !validB64u(s.iv, 16) || !validB64u(s.ct, MAX_CT_CHARS)) {
      throw new HttpError(400, 'invalid_sealed');
    }
    r.sealed = { v: 1, epk: s.epk, iv: s.iv, ct: s.ct };
    r.status = 'approved';
    audit('approved', r);
    return [200, { id, status: r.status }];
  }

  async function decline(req, id) {
    requireSameOriginJson(req);
    const r = get(id, 'request');
    requireApprovalToken(req, r);
    if (r.status !== 'pending') throw new HttpError(409, r.status);
    finish(r, 'declined');
    audit('declined', r);
    return [200, { id, status: r.status }];
  }

  // Dashboard: metadata of requests only. No public key, no tokens, no links, no ciphertext or its size.
  function dashboardList() {
    sweep();
    const rows = [...requests.values()]
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((r) => ({
        id: r.id,
        kind: r.kind,
        name: r.name,
        purpose: r.purpose,
        destination: r.destination,
        requester: r.requester,
        status: r.status,
        createdAt: new Date(r.createdAt).toISOString(),
        expiresAt: new Date(r.expiresAt).toISOString(),
      }));
    return { requests: rows };
  }

  async function revoke(req, id) {
    requireSameOriginJson(req);
    const r = get(id);
    if (r.status !== 'pending' && r.status !== 'approved') throw new HttpError(409, r.status);
    finish(r, 'revoked');
    audit('revoked', r);
    return [200, { id, status: r.status }];
  }

  // ---- deliveries: agent -> human. The daemon seals with a random key that only exists in the link's
  // fragment; the relay stores ciphertext and hands it out once ("burn after view").

  async function createDelivery(req) {
    requireCreateToken(req);
    const body = await readJson(req);
    const { name, purpose, sealed: s } = body;
    const requester = body.requester ?? 'agent';
    if (!NAME_RE.test(name || '')) throw new HttpError(400, 'invalid_name');
    if (!validString(purpose, 500)) throw new HttpError(400, 'invalid_purpose');
    if (!validString(requester, 100)) throw new HttpError(400, 'invalid_requester');
    if (!s || s.v !== 1 || !validB64u(s.n, 32) || !validB64u(s.iv, 16) || !validB64u(s.ct, MAX_CT_CHARS)) throw new HttpError(400, 'invalid_sealed');
    const ttl = body.ttlSeconds === undefined ? defaultTtl : Number(body.ttlSeconds);
    if (!Number.isInteger(ttl) || ttl < 30 || ttl > maxTtl) throw new HttpError(400, 'invalid_ttl');
    sweep();
    if (openCount() >= maxPending) throw new HttpError(429, 'too_many_pending');
    const id = newId();
    const statusToken = randomBytes(32).toString('base64url');
    const t = now();
    const r = {
      id,
      kind: 'delivery',
      name,
      purpose: purpose.trim(),
      destination: 'human (view link)',
      requester: requester.trim(),
      redeemTokenHash: hashToken(statusToken),
      status: 'pending',
      createdAt: t,
      expiresAt: t + ttl * 1000,
      purgeAt: 0,
      sealed: { v: 1, n: s.n, iv: s.iv, ct: s.ct },
    };
    requests.set(id, r);
    audit('delivery_created', r, { requester: r.requester, ttl });
    return [201, { id, statusToken, viewUrl: `${publicUrl}/v/${id}`, expiresAt: new Date(r.expiresAt).toISOString() }];
  }

  function viewMeta(id) {
    const r = get(id, 'delivery');
    return [200, {
      id: r.id,
      name: r.name,
      purpose: r.purpose,
      requester: r.requester,
      status: r.status,
      createdAt: new Date(r.createdAt).toISOString(),
      expiresAt: new Date(r.expiresAt).toISOString(),
    }];
  }

  // Needs an explicit click on the page (POST), so link previews that only GET the page do not burn it.
  function openDelivery(req, id) {
    requireSameOriginJson(req);
    const r = get(id, 'delivery');
    if (r.status !== 'pending') throw new HttpError(410, r.status);
    const sealed = r.sealed;
    finish(r, 'viewed');
    audit('viewed', r);
    return [200, { id, name: r.name, sealed }];
  }

  async function serveFile(res, file, type) {
    const body = await readFile(path.join(WEB_DIR, file));
    res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': type });
    res.end(body);
  }

  async function handle(req, res) {
    const url = new URL(req.url, 'http://relay.invalid');
    const p = url.pathname;
    const m = req.method;
    let match;

    if (m === 'GET' && (p === '/health' || p === '/version')) return [200, { ok: true, name: 'secret4agent', version: VERSION }];
    if (m === 'GET' && p === '/') return serveFile(res, 'index.html', 'text/html; charset=utf-8');
    if (m === 'GET' && /^\/r\/[A-Za-z0-9_-]{22}$/.test(p)) return serveFile(res, 'approve.html', 'text/html; charset=utf-8');
    if (m === 'GET' && (match = /^\/static\/([a-z0-9]+\.(?:js|css))$/.exec(p)) && STATIC_FILES[match[1]]) {
      return serveFile(res, match[1], STATIC_FILES[match[1]]);
    }

    if (p === '/api/daemon/requests' && m === 'POST') return createRequest(req);
    if (p === '/api/daemon/deliveries' && m === 'POST') return createDelivery(req);
    if (m === 'GET' && /^\/v\/[A-Za-z0-9_-]{22}$/.test(p)) return serveFile(res, 'view.html', 'text/html; charset=utf-8');
    if ((match = /^\/api\/view\/([^/]+)$/.exec(p)) && m === 'GET') return viewMeta(match[1]);
    if ((match = /^\/api\/view\/([^/]+)\/open$/.exec(p)) && m === 'POST') return openDelivery(req, match[1]);
    if ((match = /^\/api\/daemon\/requests\/([^/]+)$/.exec(p)) && m === 'GET') return daemonStatus(req, match[1]);
    if ((match = /^\/api\/daemon\/requests\/([^/]+)\/redeem$/.exec(p)) && m === 'POST') return redeem(req, match[1]);

    if ((match = /^\/api\/approval\/([^/]+)$/.exec(p)) && m === 'GET') {
      const r = get(match[1], 'request');
      requireApprovalToken(req, r);
      return [200, publicView(r)];
    }

    if (m === 'GET' && p === '/dashboard') return serveFile(res, 'dashboard.html', 'text/html; charset=utf-8');
    if (m === 'GET' && p === '/api/dashboard/requests') return [200, dashboardList()];
    if ((match = /^\/api\/dashboard\/requests\/([^/]+)\/revoke$/.exec(p)) && m === 'POST') return revoke(req, match[1]);
    if ((match = /^\/api\/approval\/([^/]+)$/.exec(p)) && m === 'POST') return approve(req, match[1]);
    if ((match = /^\/api\/approval\/([^/]+)\/decline$/.exec(p)) && m === 'POST') return decline(req, match[1]);

    throw new HttpError(404, 'not_found');
  }

  const server = http.createServer(async (req, res) => {
    try {
      const result = await handle(req, res);
      if (result && !res.headersSent) {
        const [status, body] = result;
        res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(body));
      }
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 500;
      if (!(err instanceof HttpError)) log({ event: 'error', message: err && err.message });
      if (!res.headersSent) {
        res.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err instanceof HttpError ? err.code : 'internal_error' }));
      } else {
        res.destroy();
      }
      // Drain unread request bodies without buffering them.
      req.resume();
    }
  });
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;

  const timer = setInterval(sweep, 5_000);
  timer.unref();
  server.on('close', () => clearInterval(timer));
  server.sweep = sweep;
  return server;
}
