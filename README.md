# safe-fetch-worker

[![Test](https://github.com/SepxoLabs/safe-fetch-worker/actions/workflows/test.yml/badge.svg)](https://github.com/SepxoLabs/safe-fetch-worker/actions/workflows/test.yml)

SSRF-safe `fetch` for [Cloudflare Workers](https://developers.cloudflare.com/workers/).

Workers have no `node:dns`, and `fetch()` will happily follow a `Location` header to whatever host it names. If your Worker requests a user-supplied URL — a link checker, a preview card, a webhook inbound — you need to decide *before each hop* whether that host is safe to touch.

This library does that in three steps:

1. Parse the URL with the WHATWG parser so decimal, octal, hex, and short IPv4 literals, plus IPv6 forms, are classified on the *normalised* host, not the raw string.
2. Resolve **both A and AAAA** over DNS-over-HTTPS and fail closed if *any* answer is private, loopback, link-local, documentation, or otherwise special-purpose. That also covers rebinding-style names such as `127.0.0.1.nip.io` and AAAA-only private targets.
3. Follow redirects with `redirect: "manual"` and re-run the same checks on every hop *before* it is fetched.

It is a standalone, dependency-free helper by [Sepxo Labs](https://sepxolabs.com) that you can drop into any Worker.

## Install

Install from GitHub:

```bash
npm install github:SepxoLabs/safe-fetch-worker
```

Or copy `src/` into your Worker. There are no runtime dependencies.

## Usage

> **Warning — do not deploy this example as an open endpoint.** As written, anyone who can reach the Worker can ask it to fetch arbitrary public URLs, which makes it an open proxy and a way to burn your Worker quota. Before production, put authentication in front of it (for example a bearer secret stored with `wrangler secret put`, checked on every request) and add rate limiting. With the Workers Rate Limiting binding, for example:
>
> ```toml
> # wrangler.toml
> [[ratelimits]]
> name = "RATE_LIMITER"
> simple = { limit = 60, period = 60 }
> ```
>
> ```js
> // At the top of your fetch handler, before parsing the URL:
> const ip = request.headers.get('cf-connecting-ip') ?? 'unknown';
> const { success } = await env.RATE_LIMITER.limit({ key: ip });
> if (!success) return Response.json({ error: 'rate limited' }, { status: 429 });
> ```
>
> Tune the limit to your traffic, and layer an allowlist on top if you only ever fetch known partners.

```js
import { parseUserUrl, guardedFetch, readCapped, SsrfError, FetchFailure } from 'safe-fetch-worker';

export default {
  async fetch(request) {
    let url;
    try {
      url = parseUserUrl(await request.text());
    } catch (err) {
      if (err instanceof SsrfError) {
        return Response.json({ error: err.en, code: err.code }, { status: 400 });
      }
      throw err;
    }

    try {
      const { response, finalUrl, chain } = await guardedFetch(url, {
        timeoutMs: 10_000,
        maxRedirects: 3,
        userAgent: 'my-worker/1.0 (+https://example.com)',
      });
      const body = await readCapped(response, 512 * 1024);
      return Response.json({
        finalUrl: finalUrl.href,
        status: response.status,
        chain,
        truncated: body.truncated,
        bytes: body.bytes,
      });
    } catch (err) {
      if (err instanceof FetchFailure) {
        return Response.json({ error: err.kind, detail: err.detail }, { status: 502 });
      }
      throw err;
    }
  },
};
```

`parseUserUrl` accepts a bare host (`example.com`) and fills in `https://`. It rejects credentials in the authority, ports other than 80/443, non-http(s) schemes, and obvious metadata or localhost names — all before any network call.

## API

| Export | Role |
| --- | --- |
| `parseUserUrl(input)` | Parse and synchronously validate user input. Returns a `URL` or throws `SsrfError`. |
| `assertSafeUrl(url, opts)` | Synchronous checks plus DoH. Throws `SsrfError` or `DnsError`. |
| `guardedFetch(url, opts)` | Fetch with per-hop re-validation. Returns `{ response, finalUrl, chain, ttfbMs }`. The body is not consumed. |
| `readCapped(response, maxBytes)` | Read at most `maxBytes` from the body. Returns `{ text, truncated, bytes }`. |
| `resolveHost(host, opts)` | A + AAAA lookup via DNS-over-HTTPS. |
| `isBlockedIp(ip)` | Classify a literal IPv4/IPv6 address. Unparseable input fails closed. |

Options of interest on `guardedFetch`:

- `fetchImpl` — inject a fetch (used by the tests; also handy in unit tests of your own Worker).
- `dnsCache` — a `Map` that memoises lookups for a single request.
- `timeoutMs` (default `10000`), `maxRedirects` (default `3`), `noFollow`, `userAgent`, `headers`, `signal`.

DoH defaults to `https://cloudflare-dns.com/dns-query`. Pass `dohUrl` to `resolveHost` / `assertSafeUrl` if you need another resolver.

## Threat model

**In scope.** A Cloudflare Worker that fetches a URL chosen by an untrusted client, including:

- IP literals and encodings (`2130706433`, `0x7f000001`, `127.1`, `[::ffff:127.0.0.1]`, fullwidth dots).
- Local and metadata hostnames (`localhost`, `*.internal`, `169.254.169.254`, cloud metadata names).
- DNS answers that include *any* private or special-purpose record, even when mixed with public ones.
- Redirects to any of the above, including relative `Location` headers.
- Credential leakage across redirect hops: when a redirect changes host (or downgrades `https` to `http`), `Authorization`, `Cookie`, `Proxy-Authorization`, and API-key/token headers are stripped before the next hop and are not restored later in the chain. Same-host redirects keep them.
- Non-http(s) schemes, odd ports, and embedded credentials.

**Out of scope / residual risk.**

- Workers cannot pin the IP from the DoH lookup into the TCP socket. A hostile nameserver could, in theory, answer a public address for the DoH query and a private address a moment later when `fetch()` resolves the name again (TTL-0 rebinding). Cloudflare's edge egress does not route to RFC1918 or loopback, which shrinks this window, but it is not a formal guarantee of this library.
- This is not an allowlist. Public hosts are allowed by default. If you need to reach only a fixed set of partners, layer an allowlist on top.
- It does not inspect response bodies for malware, and it does not replace authentication on your own origin.
- DoH itself depends on `cloudflare-dns.com` (or the resolver you pass in) being reachable from the Worker.

## Tests

```bash
npm test
```

The suite uses Node's built-in test runner (`node --test`). DNS and `fetch` are fully mocked; the tests do not make real network calls. They cover scheme and literal blocks, IPv4/IPv6 special ranges, encoding tricks, DoH failure modes, mixed public/private records, and redirect re-validation (including the requirement that a blocked hop is never requested).

## Security

To report a vulnerability, please email [hello@sepxolabs.com](mailto:hello@sepxolabs.com) instead of opening a public issue. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © Sepxo Labs
