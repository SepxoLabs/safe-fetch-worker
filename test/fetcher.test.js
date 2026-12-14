import { test } from 'node:test';
import assert from 'node:assert/strict';
import { guardedFetch, readCapped, FetchFailure, DEFAULT_USER_AGENT } from '../src/fetcher.js';

const doh = (map) => async (u) => {
  const url = new URL(u);
  const name = url.searchParams.get('name');
  const type = url.searchParams.get('type');
  const rec = map[name] || ['93.184.216.34'];
  const ips = rec.filter((ip) => (type === 'A') === !ip.includes(':'));
  return new Response(JSON.stringify({ Status: 0, Answer: ips.map((ip) => ({ type: type === 'A' ? 1 : 28, data: ip })) }));
};

function router(handlers, dohMap = { 'ok.example.com': ['93.184.216.34'] }) {
  const d = doh(dohMap);
  return async (u, init) => {
    if (u.startsWith('https://cloudflare-dns.com/')) return d(u);
    const h = handlers[u];
    if (!h) throw new Error('unexpected fetch ' + u);
    return h(init);
  };
}

test('guardedFetch returns the response, final URL, chain and ttfb', async () => {
  const fetchImpl = router({
    'https://ok.example.com/': () => new Response('hello', { status: 200 }),
  });
  const result = await guardedFetch(new URL('https://ok.example.com/'), { fetchImpl });
  assert.equal(result.response.status, 200);
  assert.equal(result.finalUrl.href, 'https://ok.example.com/');
  assert.deepEqual(result.chain, ['https://ok.example.com/']);
  assert.equal(typeof result.ttfbMs, 'number');
  assert.equal(await result.response.text(), 'hello');
});

test('default User-Agent is sent and can be overridden', async () => {
  let seenDefault;
  let seenCustom;
  const fetchImpl = router({
    'https://ok.example.com/': (init) => {
      seenDefault = init.headers['user-agent'];
      return new Response('ok');
    },
    'https://ok.example.com/custom': (init) => {
      seenCustom = init.headers['user-agent'];
      return new Response('ok');
    },
  });
  await guardedFetch(new URL('https://ok.example.com/'), { fetchImpl });
  await guardedFetch(new URL('https://ok.example.com/custom'), { fetchImpl, userAgent: 'MyBot/2.0' });
  assert.equal(seenDefault, DEFAULT_USER_AGENT);
  assert.match(DEFAULT_USER_AGENT, /^safe-fetch-worker\//);
  assert.equal(seenCustom, 'MyBot/2.0');
});

test('caller headers override the default Accept header', async () => {
  let seen;
  const fetchImpl = router({
    'https://ok.example.com/': (init) => {
      seen = init.headers;
      return new Response('{}', { headers: { 'content-type': 'application/json' } });
    },
  });
  await guardedFetch(new URL('https://ok.example.com/'), { fetchImpl, headers: { accept: 'application/json' } });
  assert.equal(seen.accept, 'application/json');
});

test('network failures surface as FetchFailure', async () => {
  const fetchImpl = router({
    'https://ok.example.com/': () => { throw new TypeError('fetch failed'); },
  });
  await assert.rejects(
    guardedFetch(new URL('https://ok.example.com/'), { fetchImpl }),
    (e) => e instanceof FetchFailure && e.kind === 'network',
  );
});

test('malformed Location header is a bad_redirect', async () => {
  const fetchImpl = router({
    'https://ok.example.com/': () => new Response(null, { status: 302, headers: { location: 'http://[not-a-url' } }),
  });
  await assert.rejects(
    guardedFetch(new URL('https://ok.example.com/'), { fetchImpl }),
    (e) => e instanceof FetchFailure && e.kind === 'bad_redirect',
  );
});

test('readCapped returns the full body when it fits', async () => {
  const res = new Response('hello world');
  const r = await readCapped(res, 1024);
  assert.equal(r.text, 'hello world');
  assert.equal(r.truncated, false);
  assert.equal(r.bytes, 11);
});

test('readCapped truncates oversized bodies', async () => {
  const payload = new Uint8Array(100).fill(65);
  const res = new Response(payload);
  const r = await readCapped(res, 40);
  assert.equal(r.bytes, 40);
  assert.equal(r.truncated, true);
  assert.equal(r.text, 'A'.repeat(40));
});

test('readCapped honours a charset hint and a meta charset tag', async () => {
  const html = '<meta charset="utf-8"><p>cà phê</p>';
  const r = await readCapped(new Response(html), 4096);
  assert.match(r.text, /cà phê/);
  assert.equal(r.truncated, false);
  const hinted = await readCapped(new Response('hello'), 4096, 'utf-8');
  assert.equal(hinted.text, 'hello');
});

test('cross-host redirect strips sensitive headers and keeps the rest', async () => {
  const seen = {};
  const fetchImpl = router({
    'https://a.example.com/': (init) => {
      seen.first = init.headers;
      return new Response(null, { status: 302, headers: { location: 'https://b.example.com/target' } });
    },
    'https://b.example.com/target': (init) => {
      seen.second = init.headers;
      return new Response('ok');
    },
  }, { 'a.example.com': ['93.184.216.34'], 'b.example.com': ['93.184.216.34'] });
  const result = await guardedFetch(new URL('https://a.example.com/'), {
    fetchImpl,
    headers: {
      Authorization: 'Bearer secret-value',
      Cookie: 'session=abc',
      'Proxy-Authorization': 'Basic xyz',
      'X-Api-Key': 'key-123',
      'x-custom': 'keep-me',
    },
  });
  assert.equal(result.finalUrl.href, 'https://b.example.com/target');
  assert.equal(seen.first.authorization, 'Bearer secret-value');
  assert.equal(seen.second.authorization, undefined);
  assert.equal(seen.second.cookie, undefined);
  assert.equal(seen.second['proxy-authorization'], undefined);
  assert.equal(seen.second['x-api-key'], undefined);
  assert.equal(seen.second['x-custom'], 'keep-me');
  assert.equal(seen.second['user-agent'], DEFAULT_USER_AGENT);
});

test('same-host redirect keeps sensitive headers; https downgrade strips them', async () => {
  const seen = {};
  const fetchImpl = router({
    'https://a.example.com/': () => new Response(null, { status: 302, headers: { location: '/next' } }),
    'https://a.example.com/next': (init) => {
      seen.sameHost = init.headers;
      return new Response(null, { status: 302, headers: { location: 'http://a.example.com/plain' } });
    },
    'http://a.example.com/plain': (init) => {
      seen.downgrade = init.headers;
      return new Response('ok');
    },
  }, { 'a.example.com': ['93.184.216.34'] });
  await guardedFetch(new URL('https://a.example.com/'), {
    fetchImpl,
    headers: { authorization: 'Bearer secret-value', cookie: 'session=abc' },
  });
  assert.equal(seen.sameHost.authorization, 'Bearer secret-value');
  assert.equal(seen.sameHost.cookie, 'session=abc');
  assert.equal(seen.downgrade.authorization, undefined);
  assert.equal(seen.downgrade.cookie, undefined);
});
