import { createRelay } from '../src/relay.js';

export async function startRelay(opts = {}) {
  const logs = [];
  const server = createRelay({ log: (e) => logs.push(e), ...opts });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { server, url, logs, close: () => new Promise((r) => server.close(r)) };
}

// What the approval page does: take id and token from the exact link, fetch metadata, seal in "the browser", post.
export function parseApproveUrl(approveUrl) {
  const u = new URL(approveUrl);
  return { id: u.pathname.split('/').pop(), token: u.searchParams.get('t') || u.hash.slice(1) };
}

export async function browserApprove(url, approveUrl, value, { seal }) {
  const { id, token } = parseApproveUrl(approveUrl);
  const meta = await (await fetch(`${url}/api/approval/${id}`, { headers: { 'X-Approval-Token': token } })).json();
  const sealed = await seal(value, meta.publicKey, { id: meta.id, name: meta.name, destination: meta.destination });
  return fetch(`${url}/api/approval/${id}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-origin', 'X-Approval-Token': token },
    body: JSON.stringify({ sealed }),
  });
}
