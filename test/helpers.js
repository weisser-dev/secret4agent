import { createRelay } from '../src/relay.js';

export async function startRelay(opts = {}) {
  const logs = [];
  const server = createRelay({ log: (e) => logs.push(e), ...opts });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { server, url, logs, close: () => new Promise((r) => server.close(r)) };
}

// What the approval page does: fetch metadata, seal in "the browser", post.
export async function browserApprove(url, id, value, { seal }) {
  const meta = await (await fetch(`${url}/api/approval/${id}`)).json();
  const sealed = await seal(value, meta.publicKey, { id: meta.id, name: meta.name, destination: meta.destination });
  return fetch(`${url}/api/approval/${id}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-origin' },
    body: JSON.stringify({ sealed }),
  });
}
