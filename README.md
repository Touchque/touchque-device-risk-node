# @touchque/device-risk-node

The official Node.js server SDK for **Touchque Device Risk**: a visitor ID for every
browser on your sign-up, password-reset, sign-in or approval page, a risk verdict for
an account, a search of your identifications, and the activity your server saw
(payments, failed sign-ins, probing, SMS codes, wrong codes).

The browser side is [`@touchque/device-risk`](https://www.npmjs.com/package/@touchque/device-risk)
(the script tag, or `identify()`). Device risk is a paid add-on: until your workspace
turns it on, every call answers 409 `device_risk_off`.

📘 Full docs: **[support.touchque.com](https://support.touchque.com)**

## Install

```bash
npm install @touchque/device-risk-node
```

Node.js 18 or later. The package has its own client: it does not need `@touchque/node`.

## Setup

Use the API key and secret of your workspace (Touchque dashboard → Developers → API keys):

```bash
TQ_API_KEY=tq_your_key
TQ_API_SECRET=your_api_secret
```

```typescript
import { TouchqueDeviceRisk } from '@touchque/device-risk-node';

const deviceRisk = new TouchqueDeviceRisk();                          // from the environment
// const deviceRisk = new TouchqueDeviceRisk({ apiKey, apiSecret });  // explicit
```

Options: `apiKey`, `apiSecret`, `baseUrl` (default `https://api.touchque.com`, or
`TQ_API_URL`; plaintext `http://` only for localhost) and `timeout` (ms, default 10000).
Every request is signed with HMAC-SHA256, like every Touchque SDK.

## Check a page's identification

With the script tag on your page, the form arrives with a `touchque_request_id` field.
Pass it as it came: missing, empty, made up or expired is still a verdict
(`report: 'missing' | 'unknown' | 'expired'`, the signal `device_identification_missing`),
never an exception.

```typescript
app.post('/sign-up', async (req, res) => {
  const r = await deviceRisk.check(req.body.touchque_request_id, {
    event: 'sign_up',                 // sign_in (default), sign_up, password_reset, approval
    externalUsername: req.body.email,
    clientIp: req.ip,
  });
  if (r.stepUp) return askForEmailCode(); // ask for more: never refuse on it alone
  // r.visitorId, r.signals, r.bot, r.network, r.accountDevice, r.suspect, r.caseCode
});
```

`check({ requestId | deviceRisk, event, externalUsername, clientIp })` is the same call
with one object; `deviceRisk` is the page's relayed report (`collect()`), sent whole.

- `stepUp`: ask for more on this page (an emailed code, a passkey, a number-matched
  approval). It fails toward asking: anything but an exact `false` is `true`.
- `accountDevice`: once an account is named, did it use this device before
  (`known`, `likely`, `new`, `first`).
- `suspect`: the suspect score in shadow (0-100, `band`, `wouldDo`, every reason with its
  points and who proves it). It decides nothing yet.
- `engine: 'unavailable'`: the risk engine could not be reached and the verdict is a
  safe default (an outage, not risk).

For sign-ins approved with Touchque, pass the requestId to `login.request` /
`risk.check` of your Touchque server SDK as `deviceRiskRequestId` instead.

## Read and search identifications

```typescript
const e = await deviceRisk.getEvent(requestId);     // the trusted identification (dre_…)

let cursor: string | null = null;
do {
  const page = await deviceRisk.searchEvents({ signal: 'device_tampered', from: '2026-11-01', cursor });
  for (const ev of page.events) console.log(ev.at, ev.visitorId, ev.caseCode);
  cursor = page.nextCursor;
} while (cursor);
```

Filters: `from`, `to` (7 days by default, at most 90), `signal`, `stepUp`, `kind`,
`origin`, `ip` (an address or CIDR range, a filter only), `account`, `visitorId`,
`requestId`, `cursor`, `limit` (1-100).

## Report activity

What a visitor did that your server saw. Touchque counts it per visitor and per network
and answers the abuse codes it raised (`abuse_card_testing`, `abuse_card_shared`,
`abuse_login_failures`, `abuse_probing`, `abuse_otp_pumping`, `abuse_code_guessing`);
for 24 hours the visitor's next checks carry them and the suspect score weighs them.

```typescript
const a = await deviceRisk.activity({
  type: 'payment_attempt',                  // login_failed, not_found, forbidden, otp_sent, code_failed
  requestId: req.body.touchque_request_id,  // or visitorId, or clientIp (a bot that never ran your page)
  clientIp: req.ip,
  outcome: 'declined',                      // approved, declined, error
  card: { bin: '424242', last4: '4242' },   // never the card number
});
if (a.signals.includes('abuse_card_testing')) stopTakingCards(); // your call
```

A card is its BIN (6-8 digits) and last 4 digits only. A card number, in any field of
`card`, throws a `TouchqueConfigError` before anything is sent. `phone` (for `otp_sent`)
and `path` (for `not_found` / `forbidden`, answered with its `pathClass`) are optional.

## Webhooks

`DeviceRiskWebhookEvents.DEVICE_RISK_SIGNAL` and `DEVICE_RISK_ALERT` are the `event`
values of Touchque's Device risk webhooks. Verify a webhook's signature with your
Touchque server SDK (`@touchque/node`) before reading it.

## Errors

- `TouchqueConfigError`: a bug in your code (a wrong `event`, a card number, a bad
  requestId for `getEvent`), thrown before any request.
- `TouchqueAPIError` (`status`, `code`, `caseCode`): Touchque answered with an error,
  e.g. 409 `device_risk_off`. `TouchqueFeatureNotInPlanError`,
  `TouchqueFeatureReadOnlyError` and `TouchqueFeatureOffError` (all `TouchqueFeatureError`,
  `feature: 'device_risk'`) when your organization cannot use Device risk here.
- `TouchqueNetworkError`: the request never reached Touchque (generally safe to retry).

## License

MIT
