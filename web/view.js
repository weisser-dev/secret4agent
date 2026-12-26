// One-time view of a secret the agent's daemon handed over. The key is in the fragment and never leaves
// this browser; the server only had ciphertext and deletes it on reveal.
import { openFromLink } from './seal.js';
import { t, applyStrings } from './i18n.js';
import { setMasked } from './mask.js';

const $ = (id) => document.getElementById(id);
const id = location.pathname.split('/').pop();
const key = location.hash.slice(1);
if (key) history.replaceState(null, '', location.pathname);

function state(text, isError = false) {
  $('state').textContent = text;
  $('state').className = isError ? 'error' : 'muted';
}

async function load() {
  applyStrings();
  if (!globalThis.crypto || !globalThis.crypto.subtle) return state(t('unsupported'), true);
  if (!key) return state(t('noKey'), true);
  const res = await fetch(`/api/view/${encodeURIComponent(id)}`, { headers: { Accept: 'application/json' } });
  if (!res.ok) return state(t('notFound'), true);
  const meta = await res.json();
  if (meta.status !== 'pending') return state(t(`view_${meta.status}`), meta.status === 'viewed');
  $('f-name').textContent = meta.name;
  $('f-purpose').textContent = meta.purpose;
  $('f-requester').textContent = meta.requester;
  $('f-expires').textContent = new Date(meta.expiresAt).toLocaleString();
  state(t('viewPending'));
  $('meta').hidden = false;

  $('reveal').addEventListener('click', async () => {
    $('reveal').disabled = true;
    try {
      const r = await fetch(`/api/view/${encodeURIComponent(id)}/open`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: '{}',
      });
      if (!r.ok) throw new Error(r.status === 410 ? t('view_viewed') : `HTTP ${r.status}`);
      const { sealed, name } = await r.json();
      $('value').value = await openFromLink(sealed, key, { id: sealed.n, name });
      setMasked($('value'), true);
      $('meta').hidden = true;
      $('secret').hidden = false;
      state(t('viewShown'));
    } catch (err) {
      $('error').textContent = `${t('failed')} (${err.message})`;
      $('error').hidden = false;
    }
  });
  let shown = false;
  $('toggle').addEventListener('click', () => {
    shown = !shown;
    setMasked($('value'), !shown);
    $('toggle').textContent = t(shown ? 'hide' : 'show');
  });
  $('copy').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('value').value);
    $('copy').textContent = t('copied');
  });
  // Do not keep the value around when the page is left.
  addEventListener('pagehide', () => ($('value').value = ''));
}

load().catch((err) => state(`${t('failed')} (${err.message})`, true));
