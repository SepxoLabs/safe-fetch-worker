import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseUserUrl, assertSafeUrl, isBlockedIp, SsrfError, DnsError, resolveHost } from '../src/ssrf.js';
import { guardedFetch, FetchFailure } from '../src/fetcher.js';

const blocked = (input) => assert.throws(() => parseUserUrl(input), (e) => e instanceof SsrfError, `should block ${input}`);
const allowed = (input) => assert.doesNotThrow(() => parseUserUrl(input), `should allow ${input}`);

test('schemes other than http/https are rejected', () => {
  for (const u of ['ftp://example.com', 'file:///etc/passwd', 'gopher://example.com', 'javascript:alert(1)', 'data:text/html,hi', 'mailto:a@b.com', 'ws://example.com', 'chrome://settings', 'view-source:http://example.com'])
    blocked(u);
});

test('empty / malformed input rejected', () => {
  for (const u of ['', '   ', null, undefined, 123, 'http://', 'https://', 'http://:80', 'http://exa mple.com', 'http://a.com\r\nHost: evil', 'x'.repeat(3000)])
    blocked(u);
});

test('localhost, *.local and metadata names blocked', () => {
  for (const u of [
    'http://localhost', 'http://LOCALHOST/', 'http://localhost.', 'http://foo.localhost', 'https://printer.local', 'http://metadata.google.internal',
    'http://metadata.google.internal.', 'http://foo.internal', 'http://intranet', 'http://router.lan', 'http://nas.home.arpa', 'http://myserver',
    'localhost:8080', 'localhost', 'http://169.254.169.254', 'http://169.254.169.254/latest/meta-data/',
  ]) blocked(u);
});

test('private / loopback / link-local IPv4 literals blocked', () => {
  for (const u of [
    'http://127.0.0.1', 'http://127.1.2.3', 'http://0.0.0.0', 'http://10.0.0.1', 'http://10.255.255.255', 'http://172.16.0.1', 'http://172.31.255.255',
    'http://192.168.1.1', 'http://169.254.0.1', 'http://100.64.0.1', 'http://100.127.255.255', 'http://192.0.0.1', 'http://198.18.0.1', 'http://224.0.0.1',
    'http://240.0.0.1', 'http://255.255.255.255', 'http://192.0.2.1', 'http://198.51.100.1', 'http://203.0.113.9',
  ]) blocked(u);
  // 172.15 and 172.32 are public
  allowed('http://172.15.0.1');
  allowed('http://172.32.0.1');
});

test('obfuscated IPv4 forms (decimal, octal, hex, short) blocked via URL normalisation', () => {
  for (const u of [
    'http://2130706433', 'http://0x7f000001', 'http://0177.0.0.1', 'http://0x7f.1', 'http://127.1', 'http://017700000001', 'http://0300.0250.0.1',
    'http://2852039166', 'http://0xA9FEA9FE', 'http://169.254.169.254.', 'http://3232235777', 'http://0x0a000001', 'http://012.0.0.1',
  ]) blocked(u);
});

test('IPv6 loopback / ULA / link-local / mapped / NAT64 / 6to4 blocked', () => {
  for (const u of [
    'http://[::1]', 'http://[::1]/', 'http://[0:0:0:0:0:0:0:1]', 'http://[::]', 'http://[::ffff:127.0.0.1]', 'http://[::ffff:7f00:1]', 'http://[::ffff:169.254.169.254]',
    'http://[::ffff:10.0.0.1]', 'http://[::ffff:192.168.0.1]', 'http://[fc00::1]', 'http://[fd12:3456:789a::1]', 'http://[fe80::1]', 'http://[fe80::1%25eth0]', 'http://[fec0::1]',
    'http://[ff02::1]', 'http://[64:ff9b::7f00:1]', 'http://[64:ff9b::a9fe:a9fe]', 'http://[2002:7f00:1::1]', 'http://[2001:db8::1]', 'http://[2001::1]', 'http://[::127.0.0.1]',
    'http://[fd00:ec2::254]', 'http://[100::1]', 'http://[0:0:0:0:0:ffff:7f00:0001]',
  ]) blocked(u);
  allowed('http://[2606:4700:4700::1111]');
  allowed('http://[2a00:1450:4001:81b::200e]');
});

test('isBlockedIp helper fails closed on garbage', () => {
  assert.equal(isBlockedIp('not-an-ip'), true);
  assert.equal(isBlockedIp('8.8.8.8'), false);
  assert.equal(isBlockedIp('1.1.1.1'), false);
  assert.equal(isBlockedIp('2606:4700:4700::1111'), false);
});

test('odd ports blocked, 80/443 ok', () => {
  for (const u of ['http://example.com:22', 'https://example.com:8443', 'http://example.com:8080', 'http://example.com:6379', 'https://example.com:25', 'http://example.com:81', 'http://example.com:0'])
    blocked(u);
  allowed('http://example.com:80');
  allowed('https://example.com:443');
  allowed('https://example.com:80'); // unusual but still 80/443
  allowed('example.com:443');
});

test('credentials in URL blocked', () => {
  for (const u of ['http://user:pass@example.com', 'https://admin@example.com', 'http://@example.com', 'http://user:@example.com', 'http://example.com@127.0.0.1', 'http://example.com:80@evil.com@127.0.0.1'])
    blocked(u);
});

test('host-confusion tricks resolve to the host the fetcher will really use', () => {
  // backslash ends the authority: the real host is example.com (the fetcher uses the same parser)
  assert.equal(parseUserUrl('http://example.com\\@127.0.0.1').hostname, 'example.com');
  blocked('http://127.0.0.1\\.example.com');
  blocked('http://127.0.0.1#@example.com');
  blocked('http://127.0.0.1?.example.com');
  blocked('http://127。0。0。1'); // fullwidth dots normalise to 127.0.0.1
  blocked('http://①②⑦.0.0.1');
});

test('normal public sites allowed, scheme-less input gets https', () => {
  allowed('https://example.com');
  allowed('example.com');
  allowed('http://example.com/path?q=1#x');
  assert.equal(parseUserUrl('example.com').protocol, 'https:');
  assert.equal(parseUserUrl('  http://Example.com:80/a  ').href, 'http://example.com/a');
});

// ---- DNS layer ----
const doh = (map) => async (u) => {
  const url = new URL(u);
  const name = url.searchParams.get('name');
  const type = url.searchParams.get('type');
  const rec = map[name];
  if (rec === 'servfail') return new Response(JSON.stringify({ Status: 2 }));
  if (rec === 'nx') return new Response(JSON.stringify({ Status: 3 }));
  if (rec === 'down') throw new Error('network');
  const ips = (rec || []).filter((ip) => (type === 'A') === !ip.includes(':'));
  return new Response(JSON.stringify({ Status: 0, Answer: ips.map((ip) => ({ type: type === 'A' ? 1 : 28, data: ip })) }));
};

test('DNS: hostname resolving to private IPv4 is blocked (rebinding-style name)', async () => {
  const fetchImpl = doh({ 'evil.example.com': ['127.0.0.1'], '127.0.0.1.nip.io': ['127.0.0.1'], 'meta.example.com': ['169.254.169.254'], 'lan.example.com': ['192.168.1.5'], 'ten.example.com': ['10.1.2.3'] });
  for (const h of ['evil.example.com', '127.0.0.1.nip.io', 'meta.example.com', 'lan.example.com', 'ten.example.com']) {
    await assert.rejects(assertSafeUrl(new URL(`http://${h}/`), { fetchImpl }), (e) => e instanceof SsrfError && e.code === 'dns_private', h);
  }
});

test('DNS: AAAA-only private target is blocked', async () => {
  const fetchImpl = doh({ 'v6.example.com': ['::1'], 'ula.example.com': ['fd00::1'], 'mapped.example.com': ['::ffff:10.0.0.1'] });
  for (const h of ['v6.example.com', 'ula.example.com', 'mapped.example.com'])
    await assert.rejects(assertSafeUrl(new URL(`https://${h}/`), { fetchImpl }), (e) => e instanceof SsrfError, h);
});

test('DNS: ANY private answer among public ones blocks (mixed records)', async () => {
  const fetchImpl = doh({ 'mix.example.com': ['93.184.216.34', '127.0.0.1'] });
  await assert.rejects(assertSafeUrl(new URL('http://mix.example.com/'), { fetchImpl }), SsrfError);
  const fetchImpl2 = doh({ 'mix6.example.com': ['93.184.216.34', 'fe80::1'] });
  await assert.rejects(assertSafeUrl(new URL('http://mix6.example.com/'), { fetchImpl: fetchImpl2 }), SsrfError);
});

test('DNS: public host passes; NXDOMAIN / no data / lookup failure fail closed', async () => {
  const fetchImpl = doh({ 'good.example.com': ['93.184.216.34', '2606:4700::6810:84e5'], 'dead.example.com': 'nx', 'empty.example.com': [], 'broken.example.com': 'servfail', 'down.example.com': 'down' });
  await assert.doesNotReject(assertSafeUrl(new URL('https://good.example.com/'), { fetchImpl }));
  await assert.rejects(assertSafeUrl(new URL('https://dead.example.com/'), { fetchImpl }), (e) => e instanceof DnsError && e.kind === 'nxdomain');
  await assert.rejects(assertSafeUrl(new URL('https://empty.example.com/'), { fetchImpl }), (e) => e instanceof DnsError && e.kind === 'nodata');
  await assert.rejects(assertSafeUrl(new URL('https://broken.example.com/'), { fetchImpl }), (e) => e instanceof DnsError && e.kind === 'error');
  await assert.rejects(assertSafeUrl(new URL('https://down.example.com/'), { fetchImpl }), (e) => e instanceof DnsError && e.kind === 'error');
});

// ---- redirects ----
function router(handlers, dohMap) {
  const d = doh(dohMap);
  return async (u, init) => {
    if (u.startsWith('https://cloudflare-dns.com/')) return d(u);
    const h = handlers[u];
    if (!h) throw new Error('unexpected fetch ' + u);
    calls.push(u);
    return h(init);
  };
}
let calls = [];
const redirect = (loc, status = 302) => () => new Response(null, { status, headers: { location: loc } });

test('redirect to blocked target is refused WITHOUT fetching it', async () => {
  const targets = ['http://127.0.0.1/admin', 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/', 'http://localhost:8080/', 'file:///etc/passwd', 'http://user:pw@example.org/', 'https://example.org:8443/', 'http://2130706433/', 'http://internal.rebind.test/'];
  for (const t of targets) {
    calls = [];
    const fetchImpl = router({ 'https://start.example.com/': redirect(t) }, { 'start.example.com': ['93.184.216.34'], 'internal.rebind.test': ['10.0.0.5'], 'example.org': ['93.184.216.34'] });
    await assert.rejects(guardedFetch(new URL('https://start.example.com/'), { fetchImpl }), (e) => e instanceof FetchFailure && e.kind === 'blocked_redirect', t);
    assert.deepEqual(calls, ['https://start.example.com/'], 'blocked hop must not be requested: ' + t);
  }
});

test('relative redirects resolve and are validated; >3 redirects stop', async () => {
  calls = [];
  const fetchImpl = router({
    'https://a.example.com/': redirect('/b'),
    'https://a.example.com/b': redirect('/c'),
    'https://a.example.com/c': redirect('/d'),
    'https://a.example.com/d': redirect('/e'),
    'https://a.example.com/e': () => new Response('ok'),
  }, { 'a.example.com': ['93.184.216.34'] });
  await assert.rejects(guardedFetch(new URL('https://a.example.com/'), { fetchImpl }), (e) => e instanceof FetchFailure && e.kind === 'redirect_limit');
  const ok = await guardedFetch(new URL('https://a.example.com/b'), { fetchImpl });
  assert.equal(ok.finalUrl.href, 'https://a.example.com/e');
  assert.equal(ok.chain.length, 4);
});

test('redirect chain public -> public hostname that resolves private is refused', async () => {
  calls = [];
  const fetchImpl = router({ 'https://start.example.com/': redirect('https://sneaky.example.net/') }, { 'start.example.com': ['93.184.216.34'], 'sneaky.example.net': ['93.184.216.34', '192.168.0.10'] });
  await assert.rejects(guardedFetch(new URL('https://start.example.com/'), { fetchImpl }), (e) => e instanceof FetchFailure && e.kind === 'blocked_redirect');
  assert.deepEqual(calls, ['https://start.example.com/']);
});

test('first hop DNS-private throws SsrfError (nothing is fetched)', async () => {
  calls = [];
  const fetchImpl = router({}, { 'rebind.example.com': ['127.0.0.1'] });
  await assert.rejects(guardedFetch(new URL('http://rebind.example.com/'), { fetchImpl }), SsrfError);
  assert.deepEqual(calls, []);
});

test('resolveHost sends both A and AAAA queries', async () => {
  const seen = [];
  const fetchImpl = async (u) => { seen.push(new URL(u).searchParams.get('type')); return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '1.2.3.4' }] })); };
  await resolveHost('x.example.com', { fetchImpl });
  assert.deepEqual(seen.sort(), ['A', 'AAAA']);
});
