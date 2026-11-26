import { describe, test, expect, vi, afterEach } from 'vitest';
import axios from 'axios';
import type { IncomingMessage } from 'http';
import type { Http2ServerRequest } from 'http2';
import { DeviceRisk } from './DeviceRisk';
import { DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS, parseDeviceRiskBotCheck, toDeviceRiskBotCheckBody } from './botCheck';
import { TouchqueAPIError, TouchqueConfigError } from './errors';
import { TouchqueDeviceRisk } from './index';
import type { HttpClient } from './core/HttpClient';
import type { DeviceRiskBotCheckRequest, DeviceRiskNodeRequest } from './types';

function fakeHttp() {
  return { post: vi.fn(), get: vi.fn() } as unknown as HttpClient;
}
const lastCall = (http: HttpClient) => (http.post as any).mock.calls.at(-1);
const bytes = (v: unknown) => Buffer.byteLength(JSON.stringify(v), 'utf8');

const CHROME_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36';
const ANSWER = {
  bot: {
    result: 'detected', category: 'ai_assistant', provider: 'OpenAI', name: 'ChatGPT-User', identity: 'verified', verifiedBy: 'ip_list',
    confidence: 'high', rule: 'directory.chatgpt_user',
    reasons: [{ code: 'ua_declared', text: 'The user agent names ChatGPT-User.' }, { code: 'ip_list_match', text: 'The address is in the list OpenAI publishes for ChatGPT-User.' }],
  },
  network: { asn: 8075, asnOrg: 'Microsoft Corporation', countryCode: 'US', hosting: true },
  suggestion: 'allow',
  rulesVersion: '2026.11.25-1',
};

describe('DeviceRisk.botCheck(): the request', () => {
  test('sends the contract body to POST /device-risk/bot-check: host and path only, tls { ciphers, ja4 } only', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue(ANSWER);
    const r = await new DeviceRisk(http).botCheck({
      ip: '203.0.113.7',
      headers: [['Host', 'shop.example.com'], ['User-Agent', 'curl/8.7.1'], ['Accept', '*/*']],
      method: 'POST',
      url: 'https://shop.example.com/sign-in?reset_token=secret#top',
      httpVersion: '1.1',
      tls: { ja4: 't13d1516h2_8daaf6152771_b186095e22b6', ciphers: '1301,1302,1303', sni: 'x' } as never,
    });
    expect(lastCall(http)).toEqual(['/device-risk/bot-check', {
      ip: '203.0.113.7',
      headers: [['Host', 'shop.example.com'], ['User-Agent', 'curl/8.7.1'], ['Accept', '*/*']],
      method: 'POST',
      url: 'https://shop.example.com/sign-in',
      httpVersion: '1.1',
      tls: { ciphers: '1301,1302,1303', ja4: 't13d1516h2_8daaf6152771_b186095e22b6' },
    }]);
    expect(r).toEqual(ANSWER);
    // Only the fields given; an HTTP version it does not know is left out, never an error.
    await new DeviceRisk(http).botCheck({ ip: '2001:db8::7', headers: [], httpVersion: '0.9' });
    expect(lastCall(http)[1]).toEqual({ ip: '2001:db8::7', headers: [] });
    await new DeviceRisk(http).botCheck({ ip: '203.0.113.7', headers: [], httpVersion: 'HTTP/2.0' });
    expect(lastCall(http)[1].httpVersion).toBe('2');
  });

  test('reads an Express request as it is: req.ip, protocol + host + originalUrl, rawHeaders in order', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue(ANSWER);
    // As Express has it, httpVersion included (it is never read).
    const req: DeviceRiskNodeRequest & { httpVersion: string } = {
      ip: '198.51.100.20', protocol: 'https', method: 'POST', httpVersion: '1.1',
      originalUrl: '/account/sign-in?next=%2Fcart', url: '/sign-in?next=%2Fcart', // url as a router mount rewrote it
      rawHeaders: ['Host', 'shop.example.com', 'User-Agent', CHROME_UA, 'Cookie', 'sid=s3cret', 'Accept-Language', 'en-US,en;q=0.9'],
      headers: { host: 'shop.example.com', 'user-agent': CHROME_UA, cookie: 'sid=s3cret', 'accept-language': 'en-US,en;q=0.9' },
      socket: { remoteAddress: '10.0.0.2' },
    };
    await new DeviceRisk(http).botCheck(req);
    // No httpVersion: req.httpVersion is the connection to your server (behind a proxy, the proxy's).
    expect(lastCall(http)[1]).toEqual({
      ip: '198.51.100.20',
      headers: [['Host', 'shop.example.com'], ['User-Agent', CHROME_UA], ['Cookie', ''], ['Accept-Language', 'en-US,en;q=0.9']],
      method: 'POST',
      url: 'https://shop.example.com/account/sign-in',
    });
    // Options replace what was read: the address behind a proxy Express does not trust; httpVersion and tls from the edge.
    await new DeviceRisk(http).botCheck(req, { ip: '203.0.113.9', httpVersion: 'HTTP/2', tls: { ja4: 't13d_x' } });
    expect(lastCall(http)[1]).toMatchObject({ ip: '203.0.113.9', httpVersion: '2', tls: { ja4: 't13d_x' } });
  });

  test('a plain Node request: the socket\'s address (::ffff: unmapped), its TLS for the scheme', () => {
    const body = toDeviceRiskBotCheckBody({
      method: 'GET', url: '/login?email=a%40b.com', httpVersion: '1.0',
      rawHeaders: ['Host', 'shop.example.com:8443', 'User-Agent', 'python-requests/2.32.3'],
      socket: { remoteAddress: '::ffff:203.0.113.7', encrypted: true },
    });
    expect(body).toEqual({
      ip: '203.0.113.7',
      headers: [['Host', 'shop.example.com:8443'], ['User-Agent', 'python-requests/2.32.3']],
      method: 'GET',
      url: 'https://shop.example.com:8443/login',
    });
    // No Host header and no authority (HTTP/1.0 allows a request with no headers at all): the path alone, headers [].
    expect(toDeviceRiskBotCheckBody({ url: '/x', rawHeaders: [], socket: { remoteAddress: '203.0.113.7' } })).toEqual({ ip: '203.0.113.7', headers: [], url: '/x' });
    // A proxy-style absolute target is the URL itself; its user:password@ never leaves your server.
    const proxied = toDeviceRiskBotCheckBody({ url: 'http://admin:hunter2@shop.example.com/admin/@me?x=1', rawHeaders: ['Host', 'shop.example.com'], socket: { remoteAddress: '203.0.113.7' } });
    expect(proxied.url).toBe('http://shop.example.com/admin/@me');
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [], url: 'https://u:p@shop.example.com/a' }).url).toBe('https://shop.example.com/a');
  });

  test('an HTTP/2 request: pseudo-headers left out (method and url carry them), :authority as the host, no httpVersion of its own', () => {
    const body = toDeviceRiskBotCheckBody({
      method: 'GET', url: '/sign-in?code=123', httpVersion: '2.0', scheme: 'https', authority: 'shop.example.com',
      rawHeaders: [':method', 'GET', ':authority', 'shop.example.com', ':scheme', 'https', ':path', '/sign-in?code=123', 'user-agent', CHROME_UA, 'accept', 'text/html'],
      headers: { ':authority': 'shop.example.com', 'user-agent': CHROME_UA, accept: 'text/html' },
      socket: { remoteAddress: '2001:db8::1' },
    });
    expect(body).toEqual({
      ip: '2001:db8::1',
      headers: [['user-agent', CHROME_UA], ['accept', 'text/html']],
      method: 'GET',
      url: 'https://shop.example.com/sign-in',
    });
  });

  test('Fastify\'s request (raw) and Koa\'s ctx (req): rawHeaders from the Node request inside', () => {
    const inner = { rawHeaders: ['Host', 'shop.example.com', 'User-Agent', 'Go-http-client/1.1'], httpVersion: '1.1', socket: { remoteAddress: '10.0.0.2' } };
    const fastify = { ip: '198.51.100.20', method: 'POST', url: '/sign-in?x=1', protocol: 'https', headers: { host: 'shop.example.com', 'user-agent': 'Go-http-client/1.1' }, raw: inner };
    const koa = { ...fastify, raw: undefined, req: inner, originalUrl: '/sign-in?x=1' };
    const expected = { ip: '198.51.100.20', headers: [['Host', 'shop.example.com'], ['User-Agent', 'Go-http-client/1.1']], method: 'POST', url: 'https://shop.example.com/sign-in' };
    expect(toDeviceRiskBotCheckBody(fastify as DeviceRiskNodeRequest)).toEqual(expected);
    expect(toDeviceRiskBotCheckBody(koa as DeviceRiskNodeRequest)).toEqual(expected);
  });
});

describe('DeviceRisk.botCheck(): secrets and order', () => {
  test('Authorization, Cookie, Proxy-Authorization, X-Api-Key and Set-Cookie go with empty values, names and places kept', () => {
    expect(DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS).toEqual(['authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'set-cookie']);
    const headers: Array<[string, string]> = [
      ['Host', 'shop.example.com'], ['Authorization', 'Bearer eyJhbGciOi'], ['User-Agent', CHROME_UA], ['cookie', 'sid=1'],
      ['PROXY-AUTHORIZATION', 'Basic dTpw'], ['X-Api-Key', 'sk_live_123'], ['Set-Cookie', 'a=1'], ['set-cookie', 'b=2'], ['Accept', '*/*'],
    ];
    const body = toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers });
    expect(body.headers).toEqual([
      ['Host', 'shop.example.com'], ['Authorization', ''], ['User-Agent', CHROME_UA], ['cookie', ''],
      ['PROXY-AUTHORIZATION', ''], ['X-Api-Key', ''], ['Set-Cookie', ''], ['set-cookie', ''], ['Accept', '*/*'],
    ]);
    // The same in Node's flat rawHeaders and in an object.
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: headers.flat() }).headers).toEqual(body.headers);
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: { authorization: 'Bearer x', cookie: 'sid=1', 'user-agent': 'curl/8.7.1', 'set-cookie': ['a=1', 'b=2'] } }).headers)
      .toEqual({ authorization: '', cookie: '', 'user-agent': 'curl/8.7.1', 'set-cookie': '' });
    expect(JSON.stringify(body)).not.toMatch(/eyJhbGciOi|sid=1|dTpw|sk_live_123|a=1|b=2/);
  });

  test('pairs and rawHeaders keep the order and the repeats; an object, a Headers or a Map goes as an object (order unknown)', () => {
    const pairs: Array<[string, string]> = [['Accept', 'text/html'], ['User-Agent', CHROME_UA], ['Accept', 'image/webp'], ['Host', 'shop.example.com']];
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: pairs }).headers).toEqual(pairs);
    // Node's req.headers when rawHeaders is missing: sent as an object, so no order is read into it.
    const node = toDeviceRiskBotCheckBody({ socket: { remoteAddress: '203.0.113.7' }, headers: { host: 'shop.example.com', 'user-agent': 'curl/8.7.1', 'x-forwarded-for': ['203.0.113.7', '10.0.0.1'] } });
    expect(node.headers).toEqual({ host: 'shop.example.com', 'user-agent': 'curl/8.7.1', 'x-forwarded-for': '203.0.113.7, 10.0.0.1' });
    // A Fetch API Headers sorts by name: never sent as if it were the visitor's order.
    const fetchHeaders = new Headers([['User-Agent', 'curl/8.7.1'], ['Accept', '*/*'], ['Set-Cookie', 'a=1'], ['Set-Cookie', 'b=2']]);
    const fromFetch = toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: fetchHeaders });
    expect(Array.isArray(fromFetch.headers)).toBe(false);
    expect(fromFetch.headers).toEqual({ accept: '*/*', 'set-cookie': '', 'user-agent': 'curl/8.7.1' });
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: new Map([['User-Agent', 'curl/8.7.1']]) }).headers).toEqual({ 'User-Agent': 'curl/8.7.1' });
  });
});

describe('DeviceRisk.botCheck(): limits', () => {
  test('over 100 headers: the first 100 in order and truncated, never an error (a bot cannot switch the check off with 101)', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue(ANSWER);
    const headers = Array.from({ length: 150 }, (_, i): [string, string] => [`X-H${i}`, `v${i}`]);
    await new DeviceRisk(http).botCheck({ ip: '203.0.113.7', headers });
    expect(lastCall(http)[1].headers).toEqual(headers.slice(0, 100));
    expect(lastCall(http)[1].truncated).toBe(true);
    // Exactly 100, and pseudo-headers, which never count: nothing left out, no truncated.
    await new DeviceRisk(http).botCheck({ ip: '203.0.113.7', headers: [[':path', '/?q=1'], ...headers.slice(0, 100)] });
    expect(lastCall(http)[1].headers).toHaveLength(100);
    expect(lastCall(http)[1]).not.toHaveProperty('truncated');
  });

  test('a name is cut to 128 characters and a value to 4096 (never half a pair), and truncated says so', () => {
    const body = toDeviceRiskBotCheckBody({
      ip: '203.0.113.7',
      headers: [[`X-${'n'.repeat(200)}`, 'v'.repeat(5000)], ['Authorization', 'a'.repeat(5000)], ['X-Emoji', `${'e'.repeat(4095)}😀`]],
    });
    const [[name, value], blanked, [, emoji]] = body.headers as Array<[string, string]>;
    expect(name).toHaveLength(128);
    expect(value).toHaveLength(4096);
    expect(blanked).toEqual(['Authorization', '']);
    expect(emoji).toBe('e'.repeat(4095));
    expect(body.truncated).toBe(true);
    // A blanked secret is not a cut.
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [['Cookie', 'c'.repeat(5000)]] })).not.toHaveProperty('truncated');
  });

  test('the body stays under 32 KB: the long values are cut to one length, the longest that fits; short ones stay whole', () => {
    const headers: Array<[string, string]> = [['User-Agent', CHROME_UA], ...Array.from({ length: 20 }, (_, i): [string, string] => [`X-Big-${i}`, 'b'.repeat(4096)])];
    const body = toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers });
    const sent = body.headers as Array<[string, string]>;
    expect(bytes(body)).toBeLessThanOrEqual(32_000);
    expect(body.truncated).toBe(true);
    expect(sent.map(([n]) => n)).toEqual(headers.map(([n]) => n));
    expect(sent[0]).toEqual(['User-Agent', CHROME_UA]);
    const lengths = new Set(sent.slice(1).map(([, v]) => v.length));
    expect(lengths.size).toBe(1);
    const [cap] = [...lengths];
    expect(cap).toBeLessThan(4096);
    // One more character each would not fit.
    expect(bytes({ ...body, headers: sent.map(([n, v], i) => [n, i ? `${v}b` : v]) })).toBeGreaterThan(32_000);
  });

  test('a long url and cipher list leave less room: every name stays, the values shrink, tls goes before any header', () => {
    const headers = Array.from({ length: 100 }, (_, i): [string, string] => [`${i}`.padStart(3, '0') + 'n'.repeat(125), 'v'.repeat(100)]);
    // Three-byte characters: 12 KB each once encoded.
    const url = `https://shop.example.com/${'€'.repeat(4000)}`;
    const sent = toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers, url, tls: { ciphers: '€'.repeat(5000) } });
    expect(bytes(sent)).toBeLessThanOrEqual(32_000);
    expect(sent.truncated).toBe(true);
    expect(sent.url).toBe(url);
    expect(sent).not.toHaveProperty('tls');
    const sentHeaders = sent.headers as Array<[string, string]>;
    expect(sentHeaders.map(([n]) => n)).toEqual(headers.map(([n]) => n));
    expect(sentHeaders[0][1].length).toBeGreaterThan(0);
    expect(sentHeaders[0][1].length).toBeLessThan(100);
    // Only escaping can make a url or cipher list crowd out the headers: tls goes, then the url, never an error.
    const control = '\u0001'.repeat(4000);
    const noTls = toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [['Accept', '*/*']], url: `/${control}`, tls: { ciphers: control } });
    expect(noTls).toEqual({ ip: '203.0.113.7', headers: [['Accept', '*/*']], url: `/${control}` });
    const bare = toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [['Accept', '*/*']], url: `/${control}${control.slice(0, 95)}`, tls: { ciphers: control } });
    expect(bytes(bare)).toBeLessThanOrEqual(32_000);
  });

  test('a header HTTP does not allow is left out, never a refused check', () => {
    const body = toDeviceRiskBotCheckBody({
      ip: '203.0.113.7',
      headers: [['X Bad', '1'], ['Caf\u00e9', '2'], ['X-Nul', 'a\u0000b'], ['X-Break', 'a\r\nX-Evil: 1'], ['Accept', '*/*']],
    });
    expect(body).toEqual({ ip: '203.0.113.7', headers: [['Accept', '*/*']], truncated: true });
  });

  test('a request with no headers at all goes as headers [] (HTTP/1.0 allows it), never refused', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue(ANSWER);
    await new DeviceRisk(http).botCheck({ ip: '203.0.113.7', headers: [] });
    expect(lastCall(http)[1]).toEqual({ ip: '203.0.113.7', headers: [] });
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: {} }).headers).toEqual({});
    // A header with no value is no header.
    expect(toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [['X-None', null], ['Accept', '*/*']] as never }).headers).toEqual([['Accept', '*/*']]);
  });

  test('the url: host and path only, a host the API reads or else the path alone, never over 4096 characters', () => {
    const url = (u: string) => toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [], url: u }).url;
    expect(url('https://Shop.Example.com:8443/a/b?c=d#e')).toBe('https://Shop.Example.com:8443/a/b');
    expect(url('https://203.0.113.7/login')).toBe('https://203.0.113.7/login');
    expect(url('http://shop.example.com')).toBe('http://shop.example.com');
    expect(url('/sign-in?x=1')).toBe('/sign-in');
    // A WebSocket upgrade is the same origin over http(s).
    expect(url('wss://shop.example.com/socket')).toBe('https://shop.example.com/socket');
    expect(url('ws://shop.example.com/socket')).toBe('http://shop.example.com/socket');
    // The Host header is the visitor's: one the API could not read goes as the path alone.
    for (const host of ['exa mple.com', 'shop.example.123', '1.2.3.256', 'shop.example.com:99999', '[2001:db8::1]', 'xn--zz.example', 'a:b:c', 'shop%2eexample']) {
      expect(url(`https://${host}/login`)).toBe('/login');
    }
    // Anything that is not a path or an http(s) URL is left out.
    for (const odd of ['*', 'ftp://shop.example.com/x', 'shop.example.com/x', '?q=1', '#top']) expect(url(odd)).toBeUndefined();
    // Never cut: a signature may cover the path.
    expect(url(`https://shop.example.com/${'p'.repeat(4096)}`)).toBeUndefined();
    expect(url(`/${'p'.repeat(4095)}`)).toHaveLength(4096);
  });

  test('the method goes only as the API reads it, 1 to 16 letters', () => {
    const method = (m: string) => toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [], method: m }).method;
    expect([method('GET'), method(' post '), method('PROPFIND')]).toEqual(['GET', 'post', 'PROPFIND']);
    expect([method('M-SEARCH'), method('M'.repeat(17)), method('G3T')]).toEqual([undefined, undefined, undefined]);
  });

  test('httpVersion and tls only as passed: ciphers cut to 4096, a JA4 over 128 characters left out', () => {
    const body = (o: Partial<DeviceRiskBotCheckRequest>) => toDeviceRiskBotCheckBody({ ip: '203.0.113.7', headers: [], ...o });
    expect([body({ httpVersion: 'h2' }).httpVersion, body({ httpVersion: 'HTTP/1.0' }).httpVersion, body({ httpVersion: 'h3' }).httpVersion]).toEqual(['2', '1.0', '3']);
    expect(body({ tls: { ciphers: 'c'.repeat(5000), ja4: 'j'.repeat(129) } }).tls).toEqual({ ciphers: 'c'.repeat(4096) });
    expect(body({ tls: { ja4: ' t13d1516h2_8daaf6152771_b186095e22b6 ' } }).tls).toEqual({ ja4: 't13d1516h2_8daaf6152771_b186095e22b6' });
    expect(body({ tls: { ja4: 'j'.repeat(129) } })).not.toHaveProperty('tls');
    // From a Node request, never: its httpVersion is your server's own connection.
    expect(toDeviceRiskBotCheckBody({ rawHeaders: [], httpVersion: '1.1', socket: { remoteAddress: '203.0.113.7' } } as DeviceRiskNodeRequest)).not.toHaveProperty('httpVersion');
  });

  test('no ip, or not one address, is a TouchqueConfigError before anything is sent', async () => {
    const http = fakeHttp();
    const dr = new DeviceRisk(http);
    for (const ip of [undefined, '', 'unknown', '203.0.113.7, 10.0.0.1', '203.0.113.7:443', '[2001:db8::1]']) {
      const err = await dr.botCheck({ ip, headers: [] } as never).catch((e) => e);
      expect(err).toBeInstanceOf(TouchqueConfigError);
      expect(err.message).toMatch(/needs the visitor's ip/);
    }
    // A Node request whose socket has gone, with no req.ip.
    await expect(dr.botCheck({ rawHeaders: [], socket: {} })).rejects.toThrow(/needs the visitor's ip/);
    expect(http.post).not.toHaveBeenCalled();
    // A zone means nothing outside the host: it is dropped, the address is kept.
    expect(toDeviceRiskBotCheckBody({ ip: ' fe80::1%eth0 ', headers: [] }).ip).toBe('fe80::1');
  });

  test('headers missing or in a shape your code got wrong, a bad tls, method or url: a TouchqueConfigError, nothing sent', async () => {
    const http = fakeHttp();
    const dr = new DeviceRisk(http);
    const bad: Array<Partial<DeviceRiskBotCheckRequest> | undefined> = [
      undefined,
      { ip: '203.0.113.7' },
      { ip: '203.0.113.7', headers: 'User-Agent: curl/8.7.1' as never },
      { ip: '203.0.113.7', headers: ['User-Agent'] },
      { ip: '203.0.113.7', headers: [['User-Agent']] },
      { ip: '203.0.113.7', headers: [['', 'x']] },
      { ip: '203.0.113.7', headers: [['User-Agent', { a: 1 }]] as never },
      { ip: '203.0.113.7', headers: [['User-Agent', ['a', 'b']]] as never },
      { ip: '203.0.113.7', headers: { 'user-agent': { a: 1 } } as never },
      { ip: '203.0.113.7', headers: [], tls: 'ja4' as never },
      { ip: '203.0.113.7', headers: [], tls: { ja4: 5 } as never },
      { ip: '203.0.113.7', headers: [], method: 5 as never },
      { ip: '203.0.113.7', headers: [], url: {} as never },
    ];
    for (const request of bad) {
      await expect(dr.botCheck(request as never)).rejects.toBeInstanceOf(TouchqueConfigError);
    }
    expect(http.post).not.toHaveBeenCalled();
  });
});

describe('DeviceRisk.botCheck(): the answer', () => {
  test('a known answer is typed; an unknown category, value or field comes through as it is', () => {
    expect(parseDeviceRiskBotCheck(ANSWER)).toEqual(ANSWER);
    const newer = parseDeviceRiskBotCheck({
      ...ANSWER,
      bot: { ...ANSWER.bot, category: 'ai_shopping_agent', verifiedBy: 'mtls', evidence: { keyId: 'k1' }, reasons: [{ code: 'x_new', text: 'A newer sign.', weight: 3 }, null, { text: 'no code' }, 'junk'] },
      network: { ...ANSWER.network, region: 'VA' },
      suggestion: 'rate_limit',
      caseCode: 'BOT-2QX',
    });
    expect(newer.bot.category).toBe('ai_shopping_agent');
    expect(newer.bot.verifiedBy).toBe('mtls');
    expect(newer.bot).toMatchObject({ evidence: { keyId: 'k1' } });
    expect(newer.bot.reasons).toEqual([{ code: 'x_new', text: 'A newer sign.', weight: 3 }]);
    expect(newer.network).toMatchObject({ region: 'VA', asn: 8075 });
    expect(newer.suggestion).toBe('rate_limit');
    expect(newer).toMatchObject({ caseCode: 'BOT-2QX' });
  });

  test('a spoofed name and a request with no bot read as they are', () => {
    const spoof = parseDeviceRiskBotCheck({
      bot: { result: 'detected', category: 'ai_crawler', provider: 'OpenAI', name: 'GPTBot', identity: 'unverified', verifiedBy: null, confidence: 'high', rule: 'directory.gptbot', reasons: [{ code: 'ip_list_miss', text: 'GPTBot is named, but the address is not in the list OpenAI publishes.' }] },
      network: null, suggestion: 'block', rulesVersion: '2026.11.25-1',
    });
    expect(spoof).toMatchObject({ bot: { identity: 'unverified', verifiedBy: null, name: 'GPTBot' }, network: null, suggestion: 'block' });
    const none = parseDeviceRiskBotCheck({ bot: { result: 'not_detected', category: null, provider: null, name: null, identity: null, verifiedBy: null, confidence: null, rule: null, reasons: [] }, network: null, suggestion: 'allow', rulesVersion: '2026.11.25-1' });
    expect(none.bot).toMatchObject({ result: 'not_detected', category: null, identity: null });
  });

  test('what cannot be read is "cannot tell": not_detected and allow, never a block', () => {
    const neutral = {
      bot: { result: 'not_detected', category: null, provider: null, name: null, identity: null, verifiedBy: null, confidence: null, rule: null, reasons: [] },
      network: null, suggestion: 'allow', rulesVersion: null,
    };
    expect(parseDeviceRiskBotCheck(null)).toEqual(neutral);
    expect(parseDeviceRiskBotCheck('<html>')).toEqual(neutral);
    expect(parseDeviceRiskBotCheck({ bot: 'x', network: [1], suggestion: 3, rulesVersion: '' })).toEqual(neutral);
    expect(parseDeviceRiskBotCheck({ network: { asn: '8075', asnOrg: 5, countryCode: '', hosting: 'yes' } }).network)
      .toEqual({ asn: null, asnOrg: null, countryCode: null, hosting: null });
  });
});

describe('DeviceRisk.botCheck() through the signed client', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  function client(post: ReturnType<typeof vi.fn>) {
    vi.spyOn(axios, 'create').mockReturnValue({ post, get: vi.fn() } as never);
    return new TouchqueDeviceRisk({ apiKey: 'tq_test_key', apiSecret: 'test_secret' });
  }
  const request = { ip: '203.0.113.7', headers: [['User-Agent', 'curl/8.7.1'], ['Cookie', 'sid=1']] as Array<[string, string]>, url: 'https://shop.example.com/a?b=c' };

  test('a signed POST with the JSON body; the answer is parsed', async () => {
    const post = vi.fn().mockResolvedValue({ data: ANSWER });
    const r = await client(post).botCheck(request);
    const [path, json, options] = post.mock.calls[0];
    expect(path).toBe('/device-risk/bot-check');
    expect(JSON.parse(json)).toEqual({ ip: '203.0.113.7', headers: [['User-Agent', 'curl/8.7.1'], ['Cookie', '']], url: 'https://shop.example.com/a' });
    expect(options.headers['x-signature']).toHaveLength(64);
    expect(r.bot.name).toBe('ChatGPT-User');
  });

  test('an API error is a TouchqueAPIError with its status and code (400 invalid_ip, 429 quota)', async () => {
    const reject = (status: number, data: object, headers: object = {}) => vi.fn().mockRejectedValue({ isAxiosError: true, response: { status, data, headers } });
    const invalid = await client(reject(400, { code: 'invalid_ip', error: 'ip must be one IPv4 or IPv6 address' })).botCheck(request).catch((e) => e);
    expect(invalid).toBeInstanceOf(TouchqueAPIError);
    expect(invalid).toMatchObject({ status: 400, code: 'invalid_ip', message: 'ip must be one IPv4 or IPv6 address' });
    const quota = await client(reject(429, { error: 'integration_quota_exceeded', message: 'Too many device_risk_bot_check requests' }, { 'retry-after': '12' })).botCheck(request).catch((e) => e);
    expect(quota).toBeInstanceOf(TouchqueAPIError);
    expect(quota).toMatchObject({ status: 429, data: { error: 'integration_quota_exceeded', retryAfter: 12 } });
  });
});

// Compile-time only (tsc): a Node request, an HTTP/2 request and a Fetch API Headers fit as they are.
function typeChecks(dr: DeviceRisk, req: IncomingMessage, h2: Http2ServerRequest, headers: Headers) {
  void dr.botCheck(req);
  void dr.botCheck(h2, { tls: { ja4: 't13d1516h2_8daaf6152771_b186095e22b6' } });
  void dr.botCheck({ ip: '203.0.113.7', headers });
  void dr.botCheck({ ip: '203.0.113.7', headers: req.rawHeaders, httpVersion: '2' });
  void dr.botCheck({ ip: '203.0.113.7', headers: req.headers });
}
void typeChecks;
