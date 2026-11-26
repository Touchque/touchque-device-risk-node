// src/DeviceRisk.ts
// Touchque Device Risk (a paid add-on, off until your workspace turns it on):
// a visitor ID for every browser on your sign-up, password-reset, sign-in or
// approval page. The page identifies with `@touchque/device-risk`
// (`identify({ siteKey, purpose })` → `{ visitorId, requestId, confidence }`)
// and sends you the requestId; never trust the page's copy: read the
// identification here (`getEvent`) or check it for an account (`check`).
// Touchque keeps keyed hashes only, with a key of your workspace alone, and
// its risk engine decides.
//
// Every signal only ever asks for more: `stepUp` means an extra check on
// this page (an emailed code, a passkey, a number-matched approval), never a
// refusal. For sign-ins approved with Touchque, pass the requestId to
// `login.request` / `risk.check` of your Touchque server SDK as
// `deviceRiskRequestId` instead.
//
// With the script tag (device.js), the form arrives with `touchque_request_id`:
//   const r = await deviceRisk.check(req.body.touchque_request_id, { event: 'sign_in', externalUsername });
// Pass it as it came. Missing, empty, made up or expired, it is still a
// verdict (`report: 'missing' | 'unknown' | 'expired'`, the signal
// device_identification_missing), never an exception: a page without the
// tag, or with it blocked, only gets the visitor a step-up.
//
// Bots that never run the page (ChatGPT-User, GPTBot, curl, scripts) are checked
// from your server, one request at a time: `botCheck(req)` (src/botCheck.ts).

import { HttpClient } from './core/HttpClient';
import { TouchqueConfigError } from './errors';
import { parseDeviceRiskBotCheck, toDeviceRiskBotCheckBody } from './botCheck';
import {
  DeviceRiskAbuseSignal,
  DeviceRiskActivityOptions,
  DeviceRiskActivityOutcome,
  DeviceRiskActivityResult,
  DeviceRiskActivityType,
  DeviceRiskBotCheckRequest,
  DeviceRiskBotCheckResult,
  DeviceRiskNodeRequest,
  DeviceRiskCheckOptions,
  DeviceRiskCheckRequest,
  DeviceRiskCheckResult,
  DeviceRiskEvent,
  DeviceRiskEventResult,
  DeviceRiskNetworkKind,
  DeviceRiskPathClass,
  DeviceRiskSearchOptions,
  DeviceRiskSearchResult,
} from './types';

export const DEVICE_RISK_EVENTS: readonly DeviceRiskEvent[] = ['sign_in', 'sign_up', 'password_reset', 'approval'];
/** What the page had sent: `ok`, `replayed`, or not a usable identification (`missing`, `unknown`, `expired`, `invalid`). */
export const DEVICE_RISK_REPORTS: readonly DeviceRiskCheckResult['report'][] = ['ok', 'replayed', 'missing', 'unknown', 'expired', 'invalid'];
/** What `activity()` reports. */
export const DEVICE_RISK_ACTIVITY_TYPES: readonly DeviceRiskActivityType[] = ['payment_attempt', 'login_failed', 'not_found', 'forbidden', 'otp_sent', 'code_failed'];
/** `payment_attempt`: what the payment provider answered. */
export const DEVICE_RISK_ACTIVITY_OUTCOMES: readonly DeviceRiskActivityOutcome[] = ['approved', 'declined', 'error'];
/** The classes of a probed path. */
export const DEVICE_RISK_PATH_CLASSES: readonly DeviceRiskPathClass[] = ['admin', 'wordpress', 'secrets', 'source', 'db_admin', 'debug', 'shell', 'other'];
/** The abuse codes an activity can raise. */
export const DEVICE_RISK_ABUSE_SIGNALS: readonly DeviceRiskAbuseSignal[] = [
  'abuse_card_testing', 'abuse_card_shared', 'abuse_login_failures', 'abuse_probing', 'abuse_otp_pumping', 'abuse_code_guessing',
];
/**
 * The kinds of network this version knows (`network.kind`, `searchEvents({ networkKind })`). An open
 * list: new values may be added in minor versions and come through as they are. Absent from older
 * servers' answers.
 */
export const DEVICE_RISK_NETWORK_KINDS: readonly DeviceRiskNetworkKind[] = [
  'residential', 'mobile_carrier', 'education', 'business', 'public_wifi', 'hosting', 'proxy', 'vpn', 'tor', 'relay', 'unknown',
];

/** The page's form field as it came: a string, or nothing (Touchque answers `missing`). */
const fieldValue = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v.slice(0, 64) : null);
/** The relayed report (`collect()`, a few KB) goes whole: a cut one cannot be decoded. Touchque checks its size. */
const reportValue = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const objectOrNull = <T>(v: unknown): T | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as T) : null);
/** The visitor as it came; a `mark` other than `trusted` or `step_up` reads as null (no mark applied). */
function visitorOf(v: unknown): DeviceRiskCheckResult['visitor'] {
  const visitor = objectOrNull<NonNullable<DeviceRiskCheckResult['visitor']>>(v);
  if (!visitor || !('mark' in visitor)) return visitor;
  return { ...visitor, mark: visitor.mark === 'trusted' || visitor.mark === 'step_up' ? visitor.mark : null };
}

/** Reads a `POST /device-risk/check` answer, failing toward asking: `stepUp` is true unless it says exactly `false`. */
export function parseDeviceRiskCheck(raw: unknown): DeviceRiskCheckResult {
  const body = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const signals = Array.isArray(body.signals)
    ? body.signals
      .filter((s): s is Record<string, unknown> => Boolean(s) && typeof (s as { code?: unknown }).code === 'string')
      .map((s) => ({
        code: s.code as string,
        text: typeof s.text === 'string' ? s.text : '',
        strength: (s.strength === 'passkey' || s.strength === 'none' ? s.strength : 'number_match') as DeviceRiskCheckResult['signals'][number]['strength'],
        ...(typeof s.enforced === 'boolean' ? { enforced: s.enforced } : {}),
        ...(s.evidence && typeof s.evidence === 'object' ? { evidence: s.evidence as Record<string, unknown> } : {}),
      }))
    : [];
  const report = DEVICE_RISK_REPORTS.includes(body.report as DeviceRiskCheckResult['report']) ? (body.report as DeviceRiskCheckResult['report']) : 'invalid';
  return {
    report,
    requestId: typeof body.requestId === 'string' ? body.requestId : null,
    visitorId: typeof body.visitorId === 'string' ? body.visitorId : null,
    confidence: typeof body.confidence === 'number' ? body.confidence : null,
    visitor: visitorOf(body.visitor),
    counts: objectOrNull(body.counts),
    network: objectOrNull(body.network),
    velocity: objectOrNull(body.velocity),
    bot: objectOrNull(body.bot),
    accountDevice: objectOrNull(body.accountDevice),
    suspect: objectOrNull(body.suspect),
    signals,
    stepUp: body.stepUp !== false,
    wouldStepUp: body.wouldStepUp === true,
    requires: body.requires === 'passkey' || body.requires === 'number_match' ? body.requires : 'none',
    mode: body.mode === 'enforce' ? 'enforce' : 'shadow',
    engine: typeof body.engine === 'string' ? body.engine : null,
    ...(typeof body.caseCode === 'string' && { caseCode: body.caseCode }),
  };
}

/** Reads a `POST /device-risk/activity` answer. */
export function parseDeviceRiskActivity(raw: unknown): DeviceRiskActivityResult {
  const body = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const pathClass = DEVICE_RISK_PATH_CLASSES.includes(body.pathClass as DeviceRiskPathClass) ? (body.pathClass as DeviceRiskPathClass) : undefined;
  return {
    recorded: body.recorded === true,
    visitorId: typeof body.visitorId === 'string' ? body.visitorId : null,
    ...(pathClass && { pathClass }),
    // New codes are added in minor versions: every string code comes through.
    signals: Array.isArray(body.signals) ? (body.signals.filter((s) => typeof s === 'string' && s) as DeviceRiskAbuseSignal[]) : [],
  };
}

const REQUEST_ID = /^dre_[A-Za-z0-9_-]{22}$/;
const BIN = /^[0-9]{6,8}$/;
const LAST4 = /^[0-9]{4}$/;
const PHONE = /^\+?[0-9]{6,15}$/;
/** 12 or more digits, spaces and dashes aside: a card number, never sent. */
const looksLikeCardNumber = (v: unknown): boolean => typeof v === 'string' && /^[0-9][0-9 -]*$/.test(v.trim()) && v.replace(/[^0-9]/g, '').length >= 12;
const CARD_NUMBER_KEYS = ['number', 'pan', 'cardNumber', 'card_number'];

/**
 * Checks a card before anything is sent: `{ bin, last4 }` only, never the
 * card number. Returns exactly `{ bin, last4 }`, so no other field of the
 * object leaves your server.
 */
function cardValue(card: unknown): { bin: string; last4: string } {
  if (!card || typeof card !== 'object' || Array.isArray(card)) {
    if (looksLikeCardNumber(card)) throw new TouchqueConfigError('deviceRisk.activity() never takes a card number: send card as { bin, last4 }');
    throw new TouchqueConfigError('deviceRisk.activity() card must be { bin: 6 to 8 digits, last4: 4 digits }');
  }
  const c = card as Record<string, unknown>;
  if (CARD_NUMBER_KEYS.some((k) => c[k] !== undefined) || looksLikeCardNumber(c.bin) || looksLikeCardNumber(c.last4)) {
    throw new TouchqueConfigError('deviceRisk.activity() never takes a card number: send card as { bin, last4 }');
  }
  if (typeof c.bin !== 'string' || !BIN.test(c.bin) || typeof c.last4 !== 'string' || !LAST4.test(c.last4)) {
    throw new TouchqueConfigError('deviceRisk.activity() card must be { bin: 6 to 8 digits, last4: 4 digits }');
  }
  return { bin: c.bin, last4: c.last4 };
}

export class DeviceRisk {
  constructor(private readonly http: HttpClient) {}

  /**
   * Checks the page's identification for an account: binds it (one account
   * per identification, 15 minutes) and asks the risk engine. Pass the form
   * field as it came: no requestId, an empty or a made-up one is still a
   * verdict, never an exception. 409 `device_risk_off` until your workspace
   * turns Device risk on.
   *
   * @example
   * const r = await deviceRisk.check(req.body.touchque_request_id, { event: 'sign_up', externalUsername: email, clientIp: req.ip });
   * if (r.stepUp) return askForEmailCode(); // never refuse on it alone
   */
  async check(requestId?: string | null | DeviceRiskCheckOptions, options: DeviceRiskCheckRequest = {}): Promise<DeviceRiskCheckResult> {
    // The object form: check({ requestId | deviceRisk, event, externalUsername, clientIp }).
    const o: DeviceRiskCheckOptions = requestId !== null && typeof requestId === 'object'
      ? requestId
      : { ...options, requestId: requestId as string | null | undefined };
    if (o.event !== undefined && !DEVICE_RISK_EVENTS.includes(o.event)) {
      throw new TouchqueConfigError(`deviceRisk.check() event must be one of ${DEVICE_RISK_EVENTS.join(', ')}`);
    }
    const id = fieldValue(o.requestId);
    const report = id ? null : reportValue(o.deviceRisk);
    const raw = await this.http.post<unknown>('/device-risk/check', {
      ...(id ? { requestId: id } : report ? { deviceRisk: report } : {}),
      ...(o.event && { event: o.event }),
      ...(o.externalUsername && { externalUsername: o.externalUsername }),
      ...(o.clientIp && { clientIp: o.clientIp }),
    });
    return parseDeviceRiskCheck(raw);
  }

  /**
   * Your workspace's identifications, newest first, one page at a time: a
   * date range (7 days by default, at most 90, within your retention) and any
   * of the filters. Pass `nextCursor` back as `cursor` until it is null; do
   * not page by moving `from`/`to`. A search that would read too much is a
   * 422 `search_too_broad`: narrow the range or add a filter. An address is a
   * filter only: no identification carries one. `networkKind` (the kind of
   * network) matches only identifications classified since that field exists;
   * `shared: false` matches only the ones counted and not shared.
   *
   * @example
   * let cursor = null;
   * do {
   *   const page = await deviceRisk.searchEvents({ signal: 'device_tampered', from: '2026-11-01', cursor });
   *   for (const e of page.events) console.log(e.at, e.visitorId, e.caseCode);
   *   cursor = page.nextCursor;
   * } while (cursor);
   */
  async searchEvents(options: DeviceRiskSearchOptions = {}): Promise<DeviceRiskSearchResult> {
    const params: Record<string, string | number | boolean> = {};
    const day = (v: Date | string) => (v instanceof Date ? v.toISOString() : v);
    if (options.from !== undefined) params.from = day(options.from);
    if (options.to !== undefined) params.to = day(options.to);
    // networkKind is not checked here: new kinds may come in a minor version (the API answers 400 invalid_network_kind).
    for (const k of ['signal', 'kind', 'origin', 'ip', 'account', 'visitorId', 'requestId', 'networkKind'] as const) {
      const v = options[k];
      if (typeof v === 'string' && v) params[k] = v;
    }
    if (typeof options.stepUp === 'boolean') params.stepUp = options.stepUp;
    if (typeof options.shared === 'boolean') params.shared = options.shared;
    if (typeof options.cursor === 'string' && options.cursor) params.cursor = options.cursor;
    if (options.limit !== undefined) {
      if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 100) throw new TouchqueConfigError('deviceRisk.searchEvents() limit must be 1 to 100');
      params.limit = options.limit;
    }
    const raw = await this.http.get<Partial<DeviceRiskSearchResult>>('/device-risk/events', params);
    return {
      events: Array.isArray(raw?.events) ? raw.events : [],
      nextCursor: typeof raw?.nextCursor === 'string' && raw.nextCursor ? raw.nextCursor : null,
      from: typeof raw?.from === 'string' ? raw.from : '',
      to: typeof raw?.to === 'string' ? raw.to : '',
    };
  }

  /** The trusted identification behind a requestId: the visitor, how sure, what the page showed, the engine's verdict. Read-only. */
  async getEvent(requestId: string): Promise<DeviceRiskEventResult> {
    if (typeof requestId !== 'string' || !REQUEST_ID.test(requestId)) throw new TouchqueConfigError('deviceRisk.getEvent() needs a requestId (dre_…)');
    return this.http.get<DeviceRiskEventResult>(`/device-risk/events/${encodeURIComponent(requestId)}`);
  }

  /**
   * Reports what a visitor did that your server saw: a card payment, a failed
   * sign-in, a probed path, an SMS code sent, a wrong coupon code. Touchque
   * counts it per visitor and per network over an hour (a card on several
   * accounts: a day) and answers the abuse codes it raised; for 24 hours the
   * visitor's next identifications and checks carry them and the suspect
   * score weighs them (shadow: they decide nothing on their own).
   *
   * Name the visitor by `requestId` (the form field as it came), `visitorId`
   * or `clientIp`; a bot that never runs your page still counts on its
   * network, so send its address. A card is `{ bin, last4 }` only: a card
   * number is refused here, before anything is sent.
   *
   * @example
   * const a = await deviceRisk.activity({
   *   type: 'payment_attempt', requestId: req.body.touchque_request_id, clientIp: req.ip,
   *   outcome: 'declined', card: { bin: '424242', last4: '4242' },
   * });
   * if (a.signals.includes('abuse_card_testing')) stopTakingCards(); // your call
   */
  async activity(options: DeviceRiskActivityOptions): Promise<DeviceRiskActivityResult> {
    if (!options || typeof options !== 'object') throw new TouchqueConfigError('deviceRisk.activity() needs { type, … }');
    const o = options;
    if (!DEVICE_RISK_ACTIVITY_TYPES.includes(o.type)) {
      throw new TouchqueConfigError(`deviceRisk.activity() type must be one of ${DEVICE_RISK_ACTIVITY_TYPES.join(', ')}`);
    }
    const card = o.card !== undefined && o.card !== null ? cardValue(o.card) : null;
    if (o.outcome !== undefined && !DEVICE_RISK_ACTIVITY_OUTCOMES.includes(o.outcome)) {
      throw new TouchqueConfigError(`deviceRisk.activity() outcome must be one of ${DEVICE_RISK_ACTIVITY_OUTCOMES.join(', ')}`);
    }
    if (o.phone !== undefined && (typeof o.phone !== 'string' || !PHONE.test(o.phone))) {
      throw new TouchqueConfigError('deviceRisk.activity() phone must be + and 6 to 15 digits');
    }
    if (o.path !== undefined && (typeof o.path !== 'string' || o.path.length > 2048)) {
      throw new TouchqueConfigError('deviceRisk.activity() path must be a string of at most 2048 characters');
    }
    if (o.externalUsername !== undefined && (typeof o.externalUsername !== 'string' || o.externalUsername.length > 255)) {
      throw new TouchqueConfigError('deviceRisk.activity() externalUsername must be a string of at most 255 characters');
    }
    const requestId = fieldValue(o.requestId);
    const visitorId = typeof o.visitorId === 'string' && o.visitorId ? o.visitorId : null;
    const clientIp = typeof o.clientIp === 'string' && o.clientIp ? o.clientIp : null;
    if (!requestId && !visitorId && !clientIp) {
      throw new TouchqueConfigError('deviceRisk.activity() needs the visitor: requestId, visitorId or clientIp');
    }
    const raw = await this.http.post<unknown>('/device-risk/activity', {
      type: o.type,
      ...(requestId && { requestId }),
      ...(visitorId && { visitorId }),
      ...(clientIp && { clientIp }),
      ...(o.externalUsername && { externalUsername: o.externalUsername }),
      ...(o.outcome && { outcome: o.outcome }),
      ...(card && { card }),
      ...(o.phone && { phone: o.phone }),
      ...(o.path && { path: o.path }),
    });
    return parseDeviceRiskActivity(raw);
  }

  /**
   * Checks one visitor request for a bot, from your server: no page and no script, so it
   * sees the bots that never run your page (ChatGPT-User, GPTBot, link previews, curl,
   * scripts). Pass the Node or Express request as it is, or `{ ip, headers, … }` from any
   * framework. Touchque answers which bot it is, whether that identity is proven (its
   * operator's signature, published addresses or reverse DNS, all checked on Touchque's
   * own servers) and what it would do. A source it cannot reach makes the answer "cannot
   * tell": never a guess, never a block.
   *
   * Sent: the address, the headers in order (Authorization, Cookie, Proxy-Authorization,
   * X-Api-Key and Set-Cookie with empty values), the method and the host and path (never
   * the query string); `httpVersion` and `tls` only when you pass what your edge saw.
   * Touchque keeps nothing of it beyond short-lived keyed-hash counters. No address, or not
   * one address, throws a `TouchqueConfigError` before anything is sent; what the visitor
   * sent never does (past 100 headers, long values, over 32 KB: kept to the API's limits,
   * with `truncated: true`). `toDeviceRiskBotCheckBody(req)` shows the body.
   *
   * `bot.identity: 'unverified'` is a spoofed name. `suggestion` is advice in shadow:
   * Touchque never enforces it.
   *
   * @example
   * const r = await deviceRisk.botCheck(req).catch(() => null); // an error is not a bot: go on
   * if (r?.suggestion === 'block') return res.status(403).end(); // a spoofed bot name: your call
   */
  async botCheck(request: DeviceRiskBotCheckRequest | DeviceRiskNodeRequest, options: Partial<DeviceRiskBotCheckRequest> = {}): Promise<DeviceRiskBotCheckResult> {
    const raw = await this.http.post<unknown>('/device-risk/bot-check', toDeviceRiskBotCheckBody(request, options));
    return parseDeviceRiskBotCheck(raw);
  }
}
