// Touchque Device Risk against the shared fake Touchque API (sdks/testing/fake-touchque-api.mjs):
// a real HTTP round trip with signed requests, the same scenarios as every Device Risk server SDK.
import { describe, test, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';
import { TouchqueDeviceRisk, TouchqueAPIError, TouchqueConfigError, TouchqueFeatureNotInPlanError } from './index';

const RID = `dre_${'a'.repeat(22)}`;
const FLAGGED = 'dre_flaggedaaaaaaaaaaaaaaa';
const VISITOR = 'tqv_fakeVisitor00000001';

describe('Touchque Device Risk against the fake API', () => {
  let fake: ChildProcess;
  let base = '';
  let dr: TouchqueDeviceRisk;
  const control = (p: string, body: object = {}): Promise<any> => fetch(`${base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json());
  const read = (p: string): Promise<any> => fetch(`${base}${p}`).then((r) => r.json());

  beforeAll(async () => {
    fake = spawn(process.execPath, [resolve(__dirname, '../testing/fake-touchque-api.mjs')], { stdio: ['ignore', 'pipe', 'inherit'] });
    const port = await new Promise<number>((res, rej) => {
      fake.once('error', rej);
      fake.stdout!.once('data', (chunk) => res(JSON.parse(String(chunk).split('\n')[0]).port));
    });
    base = `http://127.0.0.1:${port}`;
    dr = new TouchqueDeviceRisk({ apiKey: 'tq_test_key', apiSecret: 'test_secret', baseUrl: base });
  });
  afterAll(() => { fake?.kill(); });
  beforeEach(async () => { await control('/__test/reset'); });

  test('check() sends a signed request and reads the verdict', async () => {
    const r = await dr.check(FLAGGED, { event: 'sign_up', externalUsername: 'ayse@acme.com', clientIp: '203.0.113.7' });
    expect(r).toMatchObject({ report: 'ok', visitorId: VISITOR, caseCode: 'DRK-2QX', stepUp: false, wouldStepUp: true, mode: 'shadow' });
    expect(r.signals.map((s) => s.code)).toEqual(['device_many_accounts']);
    expect(r.signals[0].enforced).toBe(false);
    const sent = (await read('/__test/calls')).pop();
    expect(sent).toMatchObject({ method: 'POST', path: '/device-risk/check', body: { requestId: FLAGGED, event: 'sign_up', externalUsername: 'ayse@acme.com', clientIp: '203.0.113.7' } });
    const calm = await dr.check({ deviceRisk: 'REPORT' });
    expect(calm).toMatchObject({ signals: [], wouldStepUp: false });
  });

  test('the form field as it came is answered, never thrown', async () => {
    for (const value of [undefined, null, '']) {
      const r = await dr.check(value, { event: 'sign_in', externalUsername: 'ayse@acme.com' });
      expect(r).toMatchObject({ report: 'missing', visitorId: null, stepUp: false, wouldStepUp: true });
      expect(r.signals.map((s) => s.code)).toEqual(['device_identification_missing']);
    }
    expect((await dr.check('nope')).report).toBe('unknown');
  });

  test('getEvent() reads the trusted identification; an unknown one is a 404', async () => {
    const e = await dr.getEvent(RID);
    expect(e).toMatchObject({ requestId: RID, visitorId: VISITOR, matchedBy: 'key', verdict: { stepUp: false } });
    const err = await dr.getEvent('dre_unknownaaaaaaaaaaaaaaa').catch((x) => x);
    expect(err).toBeInstanceOf(TouchqueAPIError);
    expect(err).toMatchObject({ status: 404, code: 'not_found' });
    await expect(dr.getEvent('../users')).rejects.toBeInstanceOf(TouchqueConfigError);
  });

  test('the visitor\'s mark is the mark applied: step_up always, trusted only on a key or id match', async () => {
    let v = (await dr.check(RID)).visitor!;
    expect(v).toMatchObject({ status: 'none', mark: null });
    await control('/__test/opts', { deviceMark: 'trusted' });
    expect((await dr.check(RID)).visitor).toMatchObject({ status: 'trusted', mark: 'trusted', matchedBy: 'key' });
    expect((await dr.check(FLAGGED)).visitor).toMatchObject({ status: 'trusted', mark: null, matchedBy: 'traits' });
    expect((await dr.getEvent(RID)).visitor.mark).toBe('trusted');
    await control('/__test/opts', { deviceMark: 'step_up' });
    v = (await dr.check(FLAGGED)).visitor!;
    expect(v).toMatchObject({ status: 'step_up', mark: 'step_up' });
  });

  test('searchEvents() signs the query and pages with the opaque cursor', async () => {
    const first = await dr.searchEvents({ account: 'ada@example.com', stepUp: false, ip: '203.0.113.0/24', limit: 1 });
    expect(await read('/__test/last-device-risk-search')).toEqual({ account: 'ada@example.com', stepUp: 'false', ip: '203.0.113.0/24', limit: '1' });
    expect(first.events.map((e) => e.requestId)).toEqual(['dre_fakeEvent00000000002']);
    expect(first.nextCursor).toBeNull();
    const seen: string[] = [];
    let cursor: string | null = null;
    do {
      const page = await dr.searchEvents({ limit: 1, cursor });
      seen.push(...page.events.map((e) => e.requestId));
      cursor = page.nextCursor;
    } while (cursor);
    expect(seen).toEqual(['dre_fakeEvent00000000003', 'dre_fakeEvent00000000002', 'dre_fakeEvent00000000001']);
  });

  test('searchEvents() sends the network filters signed, as the API takes them: networkKind, and shared as true or false', async () => {
    await dr.searchEvents({ networkKind: 'education', shared: false, limit: 1 });
    expect(await read('/__test/last-device-risk-search')).toEqual({ networkKind: 'education', shared: 'false', limit: '1' });
    await dr.searchEvents({ networkKind: 'public_wifi', shared: true });
    expect(await read('/__test/last-device-risk-search')).toEqual({ networkKind: 'public_wifi', shared: 'true' });
  });

  test('activity(): a declined payment is counted for the visitor', async () => {
    const a = await dr.activity({ type: 'payment_attempt', requestId: RID, clientIp: '203.0.113.7', outcome: 'declined', card: { bin: '424242', last4: '4242' } });
    expect(a).toEqual({ recorded: true, visitorId: VISITOR, signals: [] });
    expect(await read('/__test/last-device-risk-activity')).toEqual({ type: 'payment_attempt', requestId: RID, clientIp: '203.0.113.7', outcome: 'declined', card: { bin: '424242', last4: '4242' } });
  });

  test('activity(): a flagged visitor\'s payment raises abuse_card_testing', async () => {
    const a = await dr.activity({ type: 'payment_attempt', requestId: FLAGGED, outcome: 'declined', card: { bin: '42424242', last4: '0002' } });
    expect(a.signals).toEqual(['abuse_card_testing']);
  });

  test('activity(): a probed path answers its class; an address alone has no visitor', async () => {
    const a = await dr.activity({ type: 'not_found', clientIp: '198.51.100.9', path: '/.env' });
    expect(a).toEqual({ recorded: true, visitorId: null, pathClass: 'secrets', signals: [] });
  });

  test('activity(): a card number is refused before anything is sent', async () => {
    const err = await dr.activity({ type: 'payment_attempt', requestId: RID, outcome: 'declined', card: { bin: '4242424242424242', last4: '4242' } }).catch((x) => x);
    expect(err).toBeInstanceOf(TouchqueConfigError);
    expect(await read('/__test/calls')).toEqual([]);
    expect(await read('/__test/last-device-risk-activity')).toEqual({});
  });

  test('a feature the organization cannot use is a typed error with its id', async () => {
    await control('/__test/opts', { featureRefused: 'feature_not_in_plan', feature: 'device_risk' });
    const err = await dr.check(RID).catch((x) => x);
    expect(err).toBeInstanceOf(TouchqueFeatureNotInPlanError);
    expect(err).toMatchObject({ status: 403, feature: 'device_risk', reason: 'not_in_plan' });
    await control('/__test/opts', { featureRefused: null });
  });

  test('a wrong secret is refused by the API (the signature is checked)', async () => {
    const wrong = new TouchqueDeviceRisk({ apiKey: 'tq_test_key', apiSecret: 'not_the_secret', baseUrl: base });
    const err = await wrong.check(RID).catch((x) => x);
    expect(err).toBeInstanceOf(TouchqueAPIError);
    expect(err).toMatchObject({ status: 401, code: 'bad_signature' });
  });
});
