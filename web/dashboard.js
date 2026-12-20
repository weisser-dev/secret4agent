// Dashboard: lists request metadata and allows revoking. It cannot approve: approval needs the token
// that only exists in the exact link the agent sent.
import { t, applyStrings } from './i18n.js';

const rows = document.getElementById('rows');

function cell(tr, value, tag = 'td') {
  const el = document.createElement(tag);
  el.textContent = value;
  tr.appendChild(el);
  return el;
}

async function load() {
  const res = await fetch('/api/dashboard/requests', { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(String(res.status));
  const { requests } = await res.json();
  rows.replaceChildren();
  document.getElementById('empty').hidden = requests.length > 0;
  for (const r of requests) {
    const tr = document.createElement('tr');
    const code = document.createElement('code');
    code.textContent = r.name;
    tr.appendChild(document.createElement('td')).appendChild(code);
    cell(tr, r.purpose);
    cell(tr, r.destination).className = 'mono';
    cell(tr, r.requester);
    cell(tr, new Date(r.expiresAt).toLocaleString());
    cell(tr, r.status);
    const action = cell(tr, '');
    if (r.status === 'pending' || r.status === 'approved') {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'secondary';
      b.textContent = t('revoke');
      b.addEventListener('click', () => revoke(r.id, b));
      action.appendChild(b);
    }
    rows.appendChild(tr);
  }
}

async function revoke(id, button) {
  if (!confirm(t('confirmRevoke'))) return;
  button.disabled = true;
  const res = await fetch(`/api/dashboard/requests/${encodeURIComponent(id)}/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: '{}',
  });
  if (!res.ok) showError(`${res.status}`);
  await load().catch(() => {});
}

function showError(msg) {
  const e = document.getElementById('error');
  e.textContent = msg;
  e.hidden = !msg;
}

applyStrings();
load().catch((err) => showError(err.message));
setInterval(() => load().catch(() => {}), 10000);
