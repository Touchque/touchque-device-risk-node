import { describe, test, expect, vi } from 'vitest';
import { DEVICE_RISK_NETWORK_KINDS, DeviceRisk, parseDeviceRiskActivity, parseDeviceRiskCheck } from './DeviceRisk';
import { TouchqueConfigError } from './errors';
import { TouchqueDeviceRisk, DeviceRiskWebhookEvents } from './index';
import type { HttpClient } from './core/HttpClient';
import type { DeviceRiskBot, DeviceRiskBotReason, DeviceRiskBotTool, DeviceRiskNetwork, DeviceRiskNetworkKind, DeviceRiskNetworkKindSource } from './types';

const RID = `dre_${'a'.repeat(22)}`;

function fakeHttp() {
  return { post: vi.fn(), get: vi.fn() } as unknown as HttpClient;
}

describe('DeviceRisk', () => {
  test('check() sends the requestId (or the relayed report) and only the given fields', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ report: 'ok', requestId: RID, visitorId: 'tqv_x', confidence: 0.99, signals: [], stepUp: false, wouldStepUp: false, requires: 'none', mode: 'shadow', caseCode: 'K7P-2QX' });
    const r = await new DeviceRisk(http).check({ requestId: RID, event: 'sign_up', externalUsername: 'a@b.com', clientIp: '203.0.113.7' });
    expect(http.post).toHaveBeenCalledWith('/device-risk/check', { requestId: RID, event: 'sign_up', externalUsername: 'a@b.com', clientIp: '203.0.113.7' });
    expect(r).toMatchObject({ report: 'ok', visitorId: 'tqv_x', confidence: 0.99, stepUp: false, mode: 'shadow', caseCode: 'K7P-2QX' });
    await new DeviceRisk(http).check({ deviceRisk: 'REPORT' });
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', { deviceRisk: 'REPORT' });
  });

  test('check() relays a full-size report whole (only the requestId field is capped)', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ report: 'ok', signals: [], stepUp: false });
    const report = 'A'.repeat(6144); // collect() output, base64url
    await new DeviceRisk(http).check({ deviceRisk: report, event: 'sign_up' });
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', { deviceRisk: report, event: 'sign_up' });
    await new DeviceRisk(http).check(`${RID}${'x'.repeat(100)}`);
    expect((http.post as any).mock.calls.at(-1)[1].requestId).toHaveLength(64);
  });

  test('getEvent() reads the trusted identification', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ requestId: RID, visitorId: 'tqv_x' });
    expect((await new DeviceRisk(http).getEvent(RID)).visitorId).toBe('tqv_x');
    expect(http.get).toHaveBeenCalledWith(`/device-risk/events/${RID}`);
    await expect(new DeviceRisk(http).getEvent('../users')).rejects.toBeInstanceOf(TouchqueConfigError);
  });

  test('searchEvents() sends the filters it was given and hands back the opaque cursor', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ events: [{ requestId: RID, visitorId: 'tqv_x' }], nextCursor: 'abc', from: 'f', to: 't' });
    const page = await new DeviceRisk(http).searchEvents({ from: new Date('2026-11-01T00:00:00Z'), signal: 'device_tampered', stepUp: true, ip: '203.0.113.0/24', account: '', cursor: 'prev', limit: 50 });
    expect(http.get).toHaveBeenCalledWith('/device-risk/events', { from: '2026-11-01T00:00:00.000Z', signal: 'device_tampered', stepUp: true, ip: '203.0.113.0/24', cursor: 'prev', limit: 50 });
    expect(page).toEqual({ events: [{ requestId: RID, visitorId: 'tqv_x' }], nextCursor: 'abc', from: 'f', to: 't' });
    (http.get as any).mockResolvedValue({ events: [], nextCursor: null });
    expect((await new DeviceRisk(http).searchEvents()).nextCursor).toBeNull();
    expect(http.get).toHaveBeenLastCalledWith('/device-risk/events', {});
    await expect(new DeviceRisk(http).searchEvents({ limit: 101 })).rejects.toBeInstanceOf(TouchqueConfigError);
  });

  test('searchEvents() sends the network filters: networkKind as given (an open list), shared only as true or false', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ events: [], nextCursor: null });
    const dr = new DeviceRisk(http);
    await dr.searchEvents({ networkKind: 'education', shared: false, stepUp: true });
    expect(http.get).toHaveBeenLastCalledWith('/device-risk/events', { networkKind: 'education', shared: false, stepUp: true });
    await dr.searchEvents({ networkKind: 'a_newer_kind', shared: true }); // a kind a newer server knows goes as it is
    expect(http.get).toHaveBeenLastCalledWith('/device-risk/events', { networkKind: 'a_newer_kind', shared: true });
    await dr.searchEvents({ networkKind: '', shared: 'true' as never });
    expect(http.get).toHaveBeenLastCalledWith('/device-risk/events', {});
  });

  test('one line with the form field: missing, empty or made up is sent as it is and answered, never thrown', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ report: 'missing', requestId: null, visitorId: null, signals: [{ code: 'device_identification_missing', text: 't', strength: 'number_match', enforced: false }], stepUp: false, wouldStepUp: true, requires: 'none', mode: 'shadow' });
    const dr = new DeviceRisk(http);
    const r = await dr.check(undefined);
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', {});
    expect(r).toMatchObject({ report: 'missing', visitorId: null, stepUp: false, wouldStepUp: true });
    expect(r.signals[0].code).toBe('device_identification_missing');
    await dr.check('', { event: 'sign_up', externalUsername: 'a@b.com' });
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', { event: 'sign_up', externalUsername: 'a@b.com' });
    await dr.check(null);
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', {});
    await dr.check(['x'] as never);
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', {});
    await dr.check('nope', { clientIp: '203.0.113.7' });
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', { requestId: 'nope', clientIp: '203.0.113.7' });
    await dr.check(RID, { event: 'password_reset' });
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/check', { requestId: RID, event: 'password_reset' });
    expect(parseDeviceRiskCheck({ report: 'expired' }).report).toBe('expired');
    expect(parseDeviceRiskCheck({ report: 'whatever' }).report).toBe('invalid');
  });

  test('a wrong event is a clear error before any request (a bug in your code, not the page)', async () => {
    const http = fakeHttp();
    await expect(new DeviceRisk(http).check({ deviceRisk: 'r', event: 'tracking' as never })).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(new DeviceRisk(http).check(RID, { event: 'tracking' as never })).rejects.toBeInstanceOf(TouchqueConfigError);
    expect(http.post).not.toHaveBeenCalled();
  });

  test('the answer fails toward asking: a malformed stepUp asks, junk signals are dropped', () => {
    expect(parseDeviceRiskCheck({}).stepUp).toBe(true);
    expect(parseDeviceRiskCheck({ stepUp: false }).stepUp).toBe(false);
    const r = parseDeviceRiskCheck({ report: 'ok', signals: [{ code: 'device_tampered', text: 't', strength: 'number_match', enforced: false }, null, { text: 'no code' }], mode: 'enforce', requires: 'passkey' });
    expect(r.signals).toEqual([{ code: 'device_tampered', text: 't', strength: 'number_match', enforced: false }]);
    expect(r).toMatchObject({ mode: 'enforce', requires: 'passkey', report: 'ok', network: null, velocity: null, bot: null, accountDevice: null, suspect: null });
  });

  test('engine: \'unavailable\' comes through (an outage, not risk); a normal answer has engine null', () => {
    const down = parseDeviceRiskCheck({ report: 'ok', signals: [], stepUp: true, wouldStepUp: true, requires: 'number_match', mode: 'enforce', engine: 'unavailable' });
    expect(down).toMatchObject({ engine: 'unavailable', stepUp: true, requires: 'number_match', mode: 'enforce' });
    const normal = parseDeviceRiskCheck({ report: 'ok', signals: [], stepUp: false, wouldStepUp: false, requires: 'none', mode: 'shadow' });
    expect(normal.engine).toBeNull();
    expect(normal.stepUp).toBe(false);
    expect(parseDeviceRiskCheck({ engine: 42 }).engine).toBeNull();
  });

  test('the address, the visitor\'s counts and one answer to "a bot?" come through', () => {
    const network = { countryCode: 'CH', city: 'Zürich', asn: 3303, asnOrg: 'Swisscom', type: 'isp', tor: false, hosting: false, timezoneMismatch: false };
    const r = parseDeviceRiskCheck({ report: 'ok', network, velocity: { accounts24h: 1, identifications1h: 2 }, bot: { result: 'suspected', reasons: ['pointer_synthetic'] } });
    expect(r.network).toEqual(network);
    expect(r.velocity).toMatchObject({ identifications1h: 2 });
    expect(r.bot).toEqual({ result: 'suspected', reasons: ['pointer_synthetic'] });
  });

  test('the network kind, the shared-address counts and AI agents on the page come through as sent, on check(), getEvent() and searchEvents()', async () => {
    const network: DeviceRiskNetwork = {
      countryCode: 'DE', region: null, city: 'Berlin', accuracyKm: 20, timeZone: 'Europe/Berlin', asn: 64500, asnOrg: 'Example University',
      type: 'isp', tor: false, hosting: false, hostingProvider: null, proxy: false, timezoneMismatch: false,
      kind: 'education', kindSource: 'network', vpn: false, shared: true, sharedVisitors24h: 100, sharedAccounts24h: 10, lookAlikeMatching: false,
    };
    const bot: DeviceRiskBot = {
      result: 'detected',
      reasons: ['tool_claude_agent', 'agent_pace', 'headless_window', 'emulator', 'cdp', 'cdp_input', 'input_no_focus', 'insert_text_bulk', 'scripted_click'],
      type: 'ai_agent', tools: ['claude_agent', 'comet_agent', 'genspark_agent', 'browser_use', 'stagehand', 'skyvern'], agent: null, input: ['agent_pace'],
    };
    const r = parseDeviceRiskCheck({ report: 'ok', network, bot });
    expect(r.network).toEqual(network);
    expect(r.bot).toEqual(bot);
    // A relay, a VPN company and a kind a newer server adds come through; not classified is null.
    const relay = parseDeviceRiskCheck({ network: { ...network, type: 'relay', kind: 'relay', kindSource: 'address', shared: null, sharedVisitors24h: null, sharedAccounts24h: null, lookAlikeMatching: null } }).network;
    expect(relay).toMatchObject({ type: 'relay', kind: 'relay', kindSource: 'address', shared: null, sharedVisitors24h: null, lookAlikeMatching: null });
    expect(parseDeviceRiskCheck({ network: { ...network, kind: 'vpn', vpn: true, proxy: true } }).network).toMatchObject({ kind: 'vpn', vpn: true, proxy: true });
    expect(parseDeviceRiskCheck({ network: { ...network, kind: 'a_newer_kind', kindSource: 'a_newer_source' } }).network).toMatchObject({ kind: 'a_newer_kind', kindSource: 'a_newer_source' });
    expect(parseDeviceRiskCheck({ network: { ...network, kind: null, kindSource: null, vpn: null } }).network).toMatchObject({ kind: null, kindSource: null, vpn: null });
    // An older server's network: the new fields stay absent, never made up.
    const older = { countryCode: 'CH', region: null, city: null, accuracyKm: null, timeZone: null, asn: 3303, asnOrg: 'Swisscom', type: 'isp', tor: false, hosting: false, hostingProvider: null, timezoneMismatch: false };
    const o = parseDeviceRiskCheck({ network: older }).network!;
    expect(o).toEqual(older);
    for (const k of ['kind', 'kindSource', 'vpn', 'shared', 'sharedVisitors24h', 'sharedAccounts24h', 'lookAlikeMatching', 'proxy'] as const) expect(o).not.toHaveProperty(k);
    // getEvent() and each searchEvents() item hand back the API's network and bot as they came.
    const http = fakeHttp();
    const dr = new DeviceRisk(http);
    (http.get as any).mockResolvedValueOnce({ requestId: RID, visitorId: 'tqv_x', network, bot });
    expect(await dr.getEvent(RID)).toMatchObject({ network, bot });
    (http.get as any).mockResolvedValueOnce({ events: [{ requestId: RID, network, bot }], nextCursor: null, from: 'f', to: 't' });
    expect((await dr.searchEvents({ networkKind: 'education' })).events[0]).toEqual({ requestId: RID, network, bot });
  });

  test('the types take every network kind and source, AI-agent tool and bot reason the API sends today', () => {
    // Compile-time: a value missing from a closed union (tools, reasons, type) fails `tsc`; kind and kindSource are open lists.
    const kinds: DeviceRiskNetworkKind[] = ['residential', 'mobile_carrier', 'education', 'business', 'public_wifi', 'hosting', 'proxy', 'vpn', 'tor', 'relay', 'unknown'];
    const sources: DeviceRiskNetworkKindSource[] = ['address', 'network', 'mixed', 'network_open', 'name'];
    const tools: DeviceRiskBotTool[] = ['selenium', 'playwright', 'puppeteer', 'phantomjs', 'nightmare', 'headless_chrome', 'claude_agent', 'comet_agent', 'genspark_agent', 'browser_use', 'stagehand', 'skyvern'];
    const reasons: DeviceRiskBotReason[] = [
      'webdriver', 'headless', 'agent_verified', 'pointer_synthetic', 'input_synthetic', 'agent_pace', 'zero_window', 'headless_window', 'emulator', 'soft_gpu',
      'cdp', 'cdp_input', 'input_no_focus', 'insert_text_bulk', 'scripted_click', 'agent_unverified', 'agent_claimed', ...tools.map((t) => `tool_${t}` as const),
    ];
    const types: DeviceRiskNetwork['type'][] = ['isp', 'hosting', 'tor', 'relay', 'unknown'];
    expect([kinds.length, sources.length, tools.length, reasons.length, types.length]).toEqual([11, 5, 12, 29, 5]);
    // The runtime list is the API's, in its order.
    expect(DEVICE_RISK_NETWORK_KINDS).toEqual(kinds);
  });

  test('the suspect score and the account\'s device come through; junk is null', () => {
    const suspect = { score: 42, band: 'medium', wouldDo: 'number_match', mode: 'shadow', reasons: [{ code: 'abuse_card_testing', points: 30, by: 'site', text: 't' }] };
    const accountDevice = { status: 'known', since: '2026-11-01T00:00:00.000Z' };
    const r = parseDeviceRiskCheck({ report: 'ok', suspect, accountDevice, visitor: { matchedBy: 'fpc' } });
    expect(r.suspect).toEqual(suspect);
    expect(r.accountDevice).toEqual(accountDevice);
    expect(r.visitor?.matchedBy).toBe('fpc');
    expect(parseDeviceRiskCheck({ suspect: 'x', accountDevice: [1] })).toMatchObject({ suspect: null, accountDevice: null });
  });
});

describe('DeviceRisk.activity()', () => {
  test('sends only the fields given, the card as { bin, last4 } and the form field capped like check()', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ recorded: true, visitorId: 'tqv_x', signals: ['abuse_card_testing'] });
    const a = await new DeviceRisk(http).activity({
      type: 'payment_attempt', requestId: `${RID}${'x'.repeat(100)}`, clientIp: '203.0.113.7', externalUsername: 'a@b.com',
      outcome: 'declined', card: { bin: '424242', last4: '4242', brand: 'visa' } as never,
    });
    const sent = (http.post as any).mock.calls.at(-1);
    expect(sent[0]).toBe('/device-risk/activity');
    expect(sent[1]).toEqual({ type: 'payment_attempt', requestId: `${RID}${'x'.repeat(100)}`.slice(0, 64), clientIp: '203.0.113.7', externalUsername: 'a@b.com', outcome: 'declined', card: { bin: '424242', last4: '4242' } });
    expect(a).toEqual({ recorded: true, visitorId: 'tqv_x', signals: ['abuse_card_testing'] });
    await new DeviceRisk(http).activity({ type: 'not_found', clientIp: '203.0.113.7', path: '/.env' });
    expect(http.post).toHaveBeenLastCalledWith('/device-risk/activity', { type: 'not_found', clientIp: '203.0.113.7', path: '/.env' });
  });

  test('a card number is refused before anything is sent, in any field of the card', async () => {
    const http = fakeHttp();
    const dr = new DeviceRisk(http);
    const base = { type: 'payment_attempt' as const, clientIp: '203.0.113.7', outcome: 'declined' as const };
    for (const card of [
      { bin: '4242424242424242', last4: '4242' },
      { bin: '424242', last4: '4242 4242 4242 4242' },
      { bin: '424242', last4: '4242', number: '4242424242424242' },
      { pan: '4242424242424242' },
      '4242-4242-4242-4242',
    ]) {
      const err = await dr.activity({ ...base, card: card as never }).catch((e) => e);
      expect(err).toBeInstanceOf(TouchqueConfigError);
      expect(err.message).toMatch(/never takes a card number/);
    }
    expect(http.post).not.toHaveBeenCalled();
  });

  test('a bad type, outcome, card, phone or no visitor at all is a clear error before any request', async () => {
    const http = fakeHttp();
    const dr = new DeviceRisk(http);
    await expect(dr.activity({ type: 'signup' as never, clientIp: '203.0.113.7' })).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(dr.activity({ type: 'payment_attempt', clientIp: '203.0.113.7', outcome: 'maybe' as never })).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(dr.activity({ type: 'payment_attempt', clientIp: '203.0.113.7', card: { bin: '42', last4: '4242' } })).rejects.toThrow(/bin: 6 to 8 digits/);
    await expect(dr.activity({ type: 'otp_sent', clientIp: '203.0.113.7', phone: 'call me' })).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(dr.activity({ type: 'not_found', clientIp: '203.0.113.7', path: `/${'a'.repeat(2048)}` })).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(dr.activity({ type: 'login_failed', clientIp: '1.2.3.4', externalUsername: 'a'.repeat(256) })).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(dr.activity({ type: 'login_failed', requestId: '', visitorId: null })).rejects.toThrow(/requestId, visitorId or clientIp/);
    await expect(dr.activity(undefined as never)).rejects.toBeInstanceOf(TouchqueConfigError);
    expect(http.post).not.toHaveBeenCalled();
  });

  test('the answer: recorded only when it says so, a known path class, string signals', () => {
    expect(parseDeviceRiskActivity({})).toEqual({ recorded: false, visitorId: null, signals: [] });
    expect(parseDeviceRiskActivity({ recorded: true, visitorId: null, pathClass: 'secrets', signals: ['abuse_probing', 3, null] }))
      .toEqual({ recorded: true, visitorId: null, pathClass: 'secrets', signals: ['abuse_probing'] });
    expect(parseDeviceRiskActivity({ pathClass: 'nope' })).not.toHaveProperty('pathClass');
  });
});

describe('TouchqueDeviceRisk', () => {
  test('is configured like the Touchque client: explicit or from the environment, never with a swapped key', () => {
    expect(new TouchqueDeviceRisk({ apiKey: 'tq_x', apiSecret: 's' })).toBeInstanceOf(DeviceRisk);
    expect(() => new TouchqueDeviceRisk({ apiKey: 'nope', apiSecret: 's' })).toThrow(TouchqueConfigError);
    const saved = { key: process.env.TQ_API_KEY, secret: process.env.TQ_API_SECRET };
    try {
      delete process.env.TQ_API_KEY; delete process.env.TQ_API_SECRET;
      expect(() => new TouchqueDeviceRisk()).toThrow(/TQ_API_KEY/);
      process.env.TQ_API_KEY = 'tq_env'; process.env.TQ_API_SECRET = 'env_secret';
      expect(() => new TouchqueDeviceRisk()).not.toThrow();
    } finally {
      if (saved.key === undefined) delete process.env.TQ_API_KEY; else process.env.TQ_API_KEY = saved.key;
      if (saved.secret === undefined) delete process.env.TQ_API_SECRET; else process.env.TQ_API_SECRET = saved.secret;
    }
  });

  test('never shows the key or the secret when logged', () => {
    const text = JSON.stringify(new TouchqueDeviceRisk({ apiKey: 'tq_visible', apiSecret: 'very_secret' }));
    expect(text).not.toContain('very_secret');
    expect(text).not.toContain('tq_visible');
  });

  test('the Device risk webhook event names', () => {
    expect(DeviceRiskWebhookEvents).toEqual({ DEVICE_RISK_SIGNAL: 'DEVICE_RISK_SIGNAL', DEVICE_RISK_ALERT: 'DEVICE_RISK_ALERT' });
  });

  test('the visitor\'s applied mark comes through; anything but trusted or step_up reads as null, absent stays absent', () => {
    const visitor = { firstSeenAt: 'f', lastSeenAt: 'l', seenCount: 2, status: 'trusted', labels: {}, matchedBy: 'key' };
    expect(parseDeviceRiskCheck({ report: 'ok', visitor: { ...visitor, mark: 'trusted' } }).visitor?.mark).toBe('trusted');
    expect(parseDeviceRiskCheck({ report: 'ok', visitor: { ...visitor, status: 'step_up', mark: 'step_up' } }).visitor?.mark).toBe('step_up');
    expect(parseDeviceRiskCheck({ report: 'ok', visitor: { ...visitor, mark: 'blocked' } }).visitor).toMatchObject({ status: 'trusted', mark: null });
    expect(parseDeviceRiskCheck({ report: 'ok', visitor: { ...visitor, mark: null } }).visitor?.mark).toBeNull();
    expect(parseDeviceRiskCheck({ report: 'ok', visitor }).visitor).not.toHaveProperty('mark');
    expect(parseDeviceRiskCheck({ report: 'ok', visitor: 'x' }).visitor).toBeNull();
  });
});
