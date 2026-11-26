// src/botCheck.ts
// The bot check (POST /device-risk/bot-check): one visitor request, checked from your
// server. Many bots never run your page's script (ChatGPT-User, GPTBot, link previews,
// curl, scripts), so the tag never sees them. Your server sends the request's address and
// headers; Touchque answers which bot it is, whether that identity is proven (its
// operator's signature, published addresses or reverse DNS, checked on Touchque's own
// servers) and what it would do. Touchque keeps nothing of it beyond short-lived
// keyed-hash counters.
//
// What the visitor sent never makes this throw: past the API's limits the first 100
// headers are kept, long names and values are cut and the body is fitted to 32 KB, and
// `truncated: true` tells Touchque so. A bot cannot switch the check off with 101 headers.
// Only what your code passes wrong (no address, a wrong shape) is a TouchqueConfigError.

import { isIP } from 'net';
import { TouchqueConfigError } from './errors';
import {
  DeviceRiskBotCategory,
  DeviceRiskBotCheckBody,
  DeviceRiskBotCheckReason,
  DeviceRiskBotCheckRequest,
  DeviceRiskBotCheckResult,
  DeviceRiskBotCheckTls,
  DeviceRiskBotConfidence,
  DeviceRiskBotIdentity,
  DeviceRiskBotResult,
  DeviceRiskBotSuggestion,
  DeviceRiskBotVerifiedBy,
  DeviceRiskHttpVersion,
  DeviceRiskNodeRequest,
} from './types';

/** Sent with an empty value: the name stays, so the order still shows. */
export const DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS: readonly string[] = ['authorization', 'cookie', 'proxy-authorization', 'x-api-key', 'set-cookie'];
// The values the bot check answers today. New ones are added in minor versions and come through as they are.
export const DEVICE_RISK_BOT_RESULTS: readonly DeviceRiskBotResult[] = ['detected', 'suspected', 'not_detected'];
export const DEVICE_RISK_BOT_CATEGORIES: readonly DeviceRiskBotCategory[] = [
  'ai_agent', 'ai_assistant', 'ai_crawler', 'ai_search', 'search_crawler', 'link_preview', 'seo',
  'monitoring', 'archiver', 'feed_reader', 'security_scanner', 'http_client', 'headless_browser', 'automation',
];
/** `unverified` is a spoofed name. */
export const DEVICE_RISK_BOT_IDENTITIES: readonly DeviceRiskBotIdentity[] = ['verified', 'unverified', 'claimed'];
export const DEVICE_RISK_BOT_VERIFIED_BY: readonly DeviceRiskBotVerifiedBy[] = ['signature', 'ip_list', 'reverse_dns', 'asn'];
export const DEVICE_RISK_BOT_CONFIDENCES: readonly DeviceRiskBotConfidence[] = ['high', 'medium', 'low'];
/** Advice in shadow: Touchque never enforces it. */
export const DEVICE_RISK_BOT_SUGGESTIONS: readonly DeviceRiskBotSuggestion[] = ['allow', 'block', 'challenge'];

type Pair = [string, string];

// The API's limits (a browser sends 10 to 30 headers, a few KB in all).
const MAX_HEADERS = 100;
const MAX_NAME = 128;
const MAX_VALUE = 4096;
/** 32 KB, kept a little under 32 KiB so either reading of the API's limit holds. */
const MAX_BODY_BYTES = 32_000;
/** A longer URL is left out, never cut: a signature may cover its path. */
const MAX_URL = 4096;
const MAX_JA4 = 128;
/** The methods the API reads; anything else is left out. */
const METHOD = /^[A-Za-z]{1,16}$/;
/** A header name as HTTP allows it (RFC 9110 token). */
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const BLANKED = new Set(DEVICE_RISK_BOT_CHECK_BLANKED_HEADERS);
const HTTP_VERSIONS = new Map<string, DeviceRiskHttpVersion>([
  ['1.0', '1.0'], ['1.1', '1.1'], ['2', '2'], ['2.0', '2'], ['h2', '2'], ['h2c', '2'], ['3', '3'], ['3.0', '3'], ['h3', '3'],
]);
const BAD_HEADERS = 'deviceRisk.botCheck() headers must be [name, value] pairs, a flat [name, value, …] list (Node\'s rawHeaders) or an object of strings';

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const text = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);

/** At most `n` characters as the API counts them (UTF-16 units, JavaScript's length), never half a pair. */
function cut(s: string, n: number): string {
  if (s.length <= n) return s;
  const code = s.charCodeAt(n - 1);
  return s.slice(0, code >= 0xd800 && code <= 0xdbff ? n - 1 : n);
}

/** A header value as text, or null for no value (no header). */
function headerValue(v: unknown): string | null | undefined {
  if (v === undefined || v === null) return null;
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (Array.isArray(v) && v.every((x) => typeof x === 'string')) return v.join(', ');
  return undefined; // a shape your code got wrong
}

/** One [name, value] pair, or null when it has no value. */
function pairOf(p: unknown): Pair | null {
  if (!Array.isArray(p) || p.length !== 2 || typeof p[0] !== 'string' || !p[0] || Array.isArray(p[1])) throw new TouchqueConfigError(BAD_HEADERS);
  const value = headerValue(p[1]);
  if (value === undefined) throw new TouchqueConfigError(BAD_HEADERS);
  return value === null ? null : [p[0], value];
}

/** The headers as pairs, and whether that is the order they came in. */
function readHeaders(h: unknown): { pairs: Pair[]; ordered: boolean } {
  if (h === undefined || h === null) throw new TouchqueConfigError('deviceRisk.botCheck() needs the visitor request\'s headers ([] for a request that had none)');
  if (Array.isArray(h)) {
    if (!h.every((x) => typeof x === 'string')) return { pairs: h.map(pairOf).filter((p): p is Pair => p !== null), ordered: true };
    // Node's rawHeaders: [name, value, name, value, …]. An empty list is a request with no headers at all.
    if (h.length % 2 !== 0) throw new TouchqueConfigError(BAD_HEADERS);
    const pairs: Pair[] = [];
    for (let i = 0; i < h.length; i += 2) {
      const pair = pairOf([h[i], h[i + 1]]);
      if (pair) pairs.push(pair);
    }
    return { pairs, ordered: true };
  }
  if (typeof h !== 'object') throw new TouchqueConfigError(BAD_HEADERS);
  // An object, a Fetch API Headers (it sorts by name) or a Map: not the order the visitor sent,
  // so it goes as an object and Touchque reads no order into it.
  const iterable = typeof (h as { [Symbol.iterator]?: unknown })[Symbol.iterator] === 'function';
  const entries: unknown[] = iterable ? Array.from(h as Iterable<unknown>) : Object.entries(h);
  const merged = new Map<string, string>();
  for (const e of entries) {
    if (!Array.isArray(e) || e.length !== 2 || typeof e[0] !== 'string' || !e[0]) throw new TouchqueConfigError(BAD_HEADERS);
    const value = headerValue(e[1]);
    if (value === undefined) throw new TouchqueConfigError(BAD_HEADERS);
    if (value === null) continue;
    const prev = merged.get(e[0]);
    merged.set(e[0], prev === undefined ? value : `${prev}, ${value}`);
  }
  return { pairs: [...merged], ordered: false };
}

/**
 * The first 100 headers in the order given, names and values cut to the API's limits, the
 * five secrets blanked; `truncated` when anything was left out or cut. A header HTTP does not
 * allow (a name that is not a token, a line break or NUL in the value) is left out too: the
 * API would refuse the whole check for it.
 */
function limitHeaders(pairs: Pair[]): { pairs: Pair[]; truncated: boolean } {
  const out: Pair[] = [];
  let truncated = false;
  for (const [name, value] of pairs) {
    if (name.startsWith(':')) continue; // HTTP/2 pseudo-headers: method and url carry them (and :path has the query)
    if (!TOKEN.test(name) || /[\r\n\0]/.test(value)) {
      truncated = true;
      continue;
    }
    if (out.length === MAX_HEADERS) {
      truncated = true; // more is not a browser; the rest is left out, never an error
      break;
    }
    const blanked = BLANKED.has(name.trim().toLowerCase());
    const sent = blanked ? '' : cut(value, MAX_VALUE);
    if (name.length > MAX_NAME || (!blanked && sent.length < value.length)) truncated = true;
    out.push([cut(name, MAX_NAME), sent]);
  }
  return { pairs: out, truncated };
}

function ipValue(v: unknown): string {
  let ip = typeof v === 'string' ? v.trim() : '';
  // A zone (fe80::1%eth0) means nothing outside your host.
  if (ip.includes('%')) ip = ip.slice(0, ip.indexOf('%'));
  // A dual-stack Node server shows an IPv4 visitor as ::ffff:a.b.c.d: the same address, as Touchque's lists write it.
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped && isIP(mapped[1]) === 4) ip = mapped[1];
  if (!isIP(ip)) {
    throw new TouchqueConfigError('deviceRisk.botCheck() needs the visitor\'s ip: one IPv4 or IPv6 address (behind a proxy, set Express\'s trust proxy or pass { ip })');
  }
  return ip;
}

function optionalString(field: string, v: unknown): string | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  if (typeof v !== 'string') throw new TouchqueConfigError(`deviceRisk.botCheck() ${field} must be a string`);
  return v;
}

/** The method as the API reads it (1 to 16 letters); anything else is left out. */
function methodValue(v: string | undefined): string | undefined {
  const m = v?.trim();
  return m && METHOD.test(m) ? m : undefined;
}

const DOTTED_QUAD = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

/**
 * A host Touchque reads as it is: letters, digits, dots, hyphens and underscores, an IPv4
 * address, a port up to 65535. Anything else (the Host header is the visitor's) goes as the
 * path alone, so an odd Host never makes the API refuse the check.
 */
function plainHost(authority: string): boolean {
  const m = /^([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?)(?::(\d{0,5}))?$/.exec(authority);
  if (!m || (m[2] && Number(m[2]) > 65535)) return false;
  const host = m[1].replace(/\.$/, '');
  const labels = host.split('.');
  if (labels.some((l) => /^xn--/i.test(l))) return false;
  // A name that ends in a number is read as an IPv4 address: it must be one.
  return !/^(?:\d+|0x[0-9a-f]*)$/i.test(labels[labels.length - 1]) || DOTTED_QUAD.test(host);
}

/**
 * Host and path only: the query string, the fragment and any user:password@ never leave your
 * server. A path, or an http(s) URL (ws and wss read as http and https); anything else, or
 * one over 4096 characters, is left out.
 */
function urlValue(v: string | undefined): string | undefined {
  const s = v?.trim();
  if (!s) return undefined;
  const end = s.search(/[?#]/);
  const head = end === -1 ? s : s.slice(0, end);
  let url: string | undefined;
  if (head.startsWith('/')) {
    url = head;
  } else {
    const m = /^(https?|wss?):\/\/([^/]*)(\/.*)?$/i.exec(head);
    if (!m) return undefined;
    const scheme = m[1].toLowerCase() === 'ws' ? 'http' : m[1].toLowerCase() === 'wss' ? 'https' : m[1].toLowerCase();
    const authority = m[2].slice(m[2].lastIndexOf('@') + 1);
    url = plainHost(authority) ? `${scheme}://${authority}${m[3] ?? ''}` : m[3] ?? '/';
  }
  return url.length <= MAX_URL ? url : undefined;
}

function httpVersionValue(v: unknown): DeviceRiskHttpVersion | undefined {
  if (typeof v !== 'string' && typeof v !== 'number') return undefined;
  return HTTP_VERSIONS.get(String(v).trim().toLowerCase().replace(/^http\//, '')); // anything else is left out
}

/** `{ ciphers, ja4 }` only: no other field of the object is sent. */
function tlsValue(v: unknown): DeviceRiskBotCheckTls | undefined {
  if (v === undefined || v === null) return undefined;
  if (!isObject(v)) throw new TouchqueConfigError('deviceRisk.botCheck() tls must be { ciphers?, ja4? } with string values');
  const ciphers = optionalString('tls.ciphers', v.ciphers)?.trim();
  const ja4 = optionalString('tls.ja4', v.ja4)?.trim();
  const tls: DeviceRiskBotCheckTls = {
    // The list the visitor offered can be long: cut to the API's limit.
    ...(ciphers && { ciphers: cut(ciphers, MAX_VALUE) }),
    // A longer one is not a JA4: left out.
    ...(ja4 && ja4.length <= MAX_JA4 && { ja4 }),
  };
  return tls.ciphers || tls.ja4 ? tls : undefined;
}

// ── A Node request (also Express, and Fastify's request or Koa's ctx) ─────────

const rawOf = (r: Record<string, unknown>): Record<string, unknown> | null => (isObject(r.raw) ? r.raw : isObject(r.req) ? r.req : null);

function isNodeRequest(r: Record<string, unknown>): boolean {
  const inner = rawOf(r);
  return Array.isArray(r.rawHeaders) || isObject(r.socket) || (inner !== null && Array.isArray(inner.rawHeaders));
}

function socketOf(r: Record<string, unknown>): Record<string, unknown> | null {
  const inner = rawOf(r);
  return isObject(r.socket) ? r.socket : inner && isObject(inner.socket) ? inner.socket : null;
}

/** `protocol://host` + the path as it came to your app (Express's originalUrl, before any router mount). */
function nodeUrl(r: Record<string, unknown>, pairs: Pair[]): string | undefined {
  const path = text(r.originalUrl) ?? text(r.url);
  if (!path) return undefined;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return path; // an absolute target, as a proxy request has
  if (!path.startsWith('/')) return undefined; // `*` (OPTIONS *): no URL
  // The Host header as it came; HTTP/2 has none, its :authority instead.
  const hostPair = pairs.find(([n]) => n.toLowerCase() === 'host' || n === ':authority');
  const host = text(hostPair?.[1]) ?? text(r.authority);
  if (!host) return path;
  const scheme = text(text(r.protocol)?.replace(/:$/, '')) ?? text(r.scheme) ?? (socketOf(r)?.encrypted ? 'https' : 'http');
  return `${scheme}://${host}${path}`;
}

/**
 * Keeps the body under 32 KB. Only an abnormal request needs it: the longest values are cut to
 * one length, the longest that fits. Names always fit (100 of 128 characters); only a url or
 * cipher list made long by escaping can crowd them out, so tls goes first, then the url, and
 * the last headers only after that.
 */
function fitBody(make: (pairs: Pair[], cap: number, drop: number) => DeviceRiskBotCheckBody, pairs: Pair[]): DeviceRiskBotCheckBody {
  const fits = (b: DeviceRiskBotCheckBody) => Buffer.byteLength(JSON.stringify(b), 'utf8') <= MAX_BODY_BYTES;
  const whole = make(pairs, MAX_VALUE, 0);
  if (fits(whole)) return whole;
  let drop = 0; // 1: without tls, 2: without tls and the url
  while (drop < 2 && !fits(make(pairs, 0, drop))) drop++;
  let low = 0;
  let high = MAX_VALUE - 1;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (fits(make(pairs, mid, drop))) low = mid;
    else high = mid - 1;
  }
  let n = pairs.length;
  let body = make(pairs, low, drop);
  while (!fits(body) && n > 0) body = make(pairs.slice(0, --n), 0, drop);
  return body;
}

/**
 * Exactly what `botCheck()` sends for a request, to review before you turn it on:
 * `{ ip, headers, method?, url?, httpVersion?, tls?, truncated? }`. Takes a Node or Express
 * request as it is (`rawHeaders` in order, `req.ip` or the socket's address, the URL from
 * protocol + host + originalUrl), or `{ ip, headers, … }` from any framework; `options`
 * replace what was read (`{ ip }` when `req.ip` is not the visitor's). `httpVersion` and
 * `tls` go only when you pass them: what your edge saw, never your server's own connection.
 */
export function toDeviceRiskBotCheckBody(
  request: DeviceRiskBotCheckRequest | DeviceRiskNodeRequest,
  options: Partial<DeviceRiskBotCheckRequest> = {},
): DeviceRiskBotCheckBody {
  if (!isObject(request)) {
    throw new TouchqueConfigError('deviceRisk.botCheck() needs the visitor request: a Node or Express request, or { ip, headers }');
  }
  const r = request as Record<string, unknown>;
  const o: Record<string, unknown> = isObject(options) ? options : {};
  const node = isNodeRequest(r);
  const inner = rawOf(r);
  const ip = ipValue(o.ip ?? r.ip ?? (node ? socketOf(r)?.remoteAddress : undefined));
  const nodeHeaders = node ? (Array.isArray(r.rawHeaders) ? r.rawHeaders : inner && Array.isArray(inner.rawHeaders) ? inner.rawHeaders : r.headers) : undefined;
  const { pairs, ordered } = readHeaders(o.headers ?? (node ? nodeHeaders : r.headers));
  const method = methodValue(optionalString('method', o.method ?? r.method));
  const url = urlValue(o.url !== undefined && o.url !== null ? optionalString('url', o.url) : node ? nodeUrl(r, pairs) : optionalString('url', r.url));
  // A Node request's httpVersion is the connection to your server: behind a proxy, the proxy's.
  const httpVersion = httpVersionValue(o.httpVersion ?? (node ? undefined : r.httpVersion));
  const tls = tlsValue(o.tls ?? (node ? undefined : r.tls));
  const limited = limitHeaders(pairs);
  return fitBody((kept, cap, drop) => {
    const headers = kept.map(([n, v]): Pair => [n, cut(v, cap)]);
    const truncated = limited.truncated || kept.length < limited.pairs.length || headers.some(([, v], i) => v.length < kept[i][1].length);
    return {
      ip,
      headers: ordered ? headers : Object.fromEntries(headers),
      ...(method && { method }),
      ...(drop < 2 && url && { url }),
      ...(httpVersion && { httpVersion }),
      ...(drop < 1 && tls && { tls }),
      ...(truncated && { truncated: true as const }),
    };
  }, limited.pairs);
}

// ── The answer ────────────────────────────────────────────────────────────────

function reasonsOf(v: unknown): DeviceRiskBotCheckReason[] {
  if (!Array.isArray(v)) return [];
  return v
    .filter((x): x is Record<string, unknown> => isObject(x) && typeof x.code === 'string' && x.code !== '')
    .map((x) => ({ ...x, code: x.code as string, text: typeof x.text === 'string' ? x.text : '' }));
}

/**
 * Reads a `POST /device-risk/bot-check` answer. Fields and values a newer Touchque adds
 * come through as they are (a new category, a new field). What it cannot read is
 * "cannot tell": `not_detected` and `allow`, never a block.
 */
export function parseDeviceRiskBotCheck(raw: unknown): DeviceRiskBotCheckResult {
  const body = isObject(raw) ? raw : {};
  const bot = isObject(body.bot) ? body.bot : {};
  const network = isObject(body.network) ? body.network : null;
  return {
    ...body,
    bot: {
      ...bot,
      result: text(bot.result) ?? 'not_detected',
      category: text(bot.category),
      provider: text(bot.provider),
      name: text(bot.name),
      identity: text(bot.identity),
      verifiedBy: text(bot.verifiedBy),
      confidence: text(bot.confidence),
      rule: text(bot.rule),
      reasons: reasonsOf(bot.reasons),
    },
    network: network && {
      ...network,
      asn: typeof network.asn === 'number' && Number.isInteger(network.asn) ? network.asn : null,
      asnOrg: text(network.asnOrg),
      countryCode: text(network.countryCode),
      hosting: typeof network.hosting === 'boolean' ? network.hosting : null,
    },
    suggestion: text(body.suggestion) ?? 'allow',
    rulesVersion: text(body.rulesVersion),
  };
}
