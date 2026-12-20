import { seal, fingerprint } from './seal.js';
import { t, applyStrings } from './i18n.js';

const $ = (id) => document.getElementById(id);
const id = location.pathname.split('/').pop();
// The approval token is in the fragment, so it never reaches server or proxy logs.
const token = location.hash.slice(1);
const authHeaders = { Accept: 'application/json', 'X-Approval-Token': token };

function showState(text, isError = false) {
  $('state').textContent = text;
  $('state').className = isError ? 'error' : 'muted';
}

function showError(text) {
  $('error').textContent = text;
  $('error').hidden = !text;
}

function finish(text) {
  $('value').value = '';
  $('request').hidden = true;
  showError('');
  showState(text);
}

async function load() {
  applyStrings();
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    showState(t('unsupported'), true);
    return;
  }
  if (!token) {
    showState(t('noToken'), true);
    return;
  }
  const res = await fetch(`/api/approval/${encodeURIComponent(id)}`, { headers: authHeaders });
  if (!res.ok) {
    showState(t('notFound'), true);
    return;
  }
  const req = await res.json();
  if (req.status !== 'pending') {
    showState(t(`status_${req.status}`));
    return;
  }
  $('f-name').textContent = req.name;
  $('f-purpose').textContent = req.purpose;
  $('f-destination').textContent = req.destination;
  $('f-requester').textContent = req.requester;
  const expires = new Date(req.expiresAt);
  const mins = Math.max(0, Math.round((expires - Date.now()) / 60000));
  $('f-expires').textContent = `${expires.toLocaleString()} (${t('inMinutes', { m: mins })})`;
  $('f-fingerprint').textContent = await fingerprint(req.publicKey);
  showState(t('pending'));
  $('request').hidden = false;

  const form = $('form');
  const send = $('send');
  const decline = $('decline');

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const value = $('value').value;
    if (!value) {
      showError(t('empty'));
      return;
    }
    send.disabled = decline.disabled = true;
    try {
      const sealed = await seal(value, req.publicKey, { id: req.id, name: req.name, destination: req.destination });
      $('value').value = '';
      const r = await fetch(`/api/approval/${encodeURIComponent(id)}`, {
        method: 'POST',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ sealed }),
      });
      if (!r.ok) throw new Error(String(r.status));
      finish(t('sent'));
    } catch {
      showError(t('failed'));
      send.disabled = decline.disabled = false;
    }
  });

  decline.addEventListener('click', async () => {
    if (!confirm(t('confirmDecline'))) return;
    send.disabled = decline.disabled = true;
    const r = await fetch(`/api/approval/${encodeURIComponent(id)}/decline`, {
      method: 'POST',
      headers: { ...authHeaders, 'Content-Type': 'application/json' },
      body: '{}',
    });
    if (r.ok) finish(t('declinedNow'));
    else {
      showError(t('failed'));
      send.disabled = decline.disabled = false;
    }
  });
}

load().catch(() => showState(t('failed'), true));
