# @touchque/device-risk-node

The official Node.js server SDK for **Touchque Device Risk**: a visitor ID for every
browser on your sign-up, password-reset, sign-in or approval page, a risk verdict for
an account, a search of your identifications, the activity your server saw
(payments, failed sign-ins, probing, SMS codes, wrong codes), and a bot check of one
request for the bots that never run your page.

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
- `network`: the address and the kind of network (see [The network](#the-network)).
- `bot`: one answer to "a bot?" (`result`, `reasons`, `type`, `tools`, `agent`, `input`).
  `tools` names the automation tools (`selenium`, `playwright`, `puppeteer`, `phantomjs`,
  `nightmare`, `headless_chrome`) and the AI agents (`claude_agent`: the Claude app's
  browser or Claude in Chrome; `comet_agent`: Perplexity Comet; `genspark_agent`,
  `browser_use`, `stagehand`, `skyvern`) whose marks were on the page, each also a
  `tool_<name>` reason. Other reasons include signs that software drives the page (`cdp`,
  `cdp_input`, `input_no_focus`, `insert_text_bulk`, `scripted_click`), `headless_window`
  and `emulator`. New tools and reasons are added in minor versions.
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
`requestId`, `networkKind`, `shared`, `cursor`, `limit` (1-100).

`networkKind` (a `network.kind`) matches only identifications classified since that field
exists: older ones have none. `shared: true` finds identifications whose own address was
shared; `shared: false` only the ones counted and not shared, so an identification that was
not counted matches neither. Older servers ignore both filters.

## The network

`network` (on `check()`, `getEvent()` and each `searchEvents()` item) is the address as the
risk engine saw it: the place (never coordinates), the operator and the kind of network.
`kind` is `residential`, `mobile_carrier`, `education`, `business`, `public_wifi`,
`hosting`, `proxy`, `vpn`, `tor`, `relay` (Apple's iCloud Private Relay) or `unknown`. It
is an open list: new values may be added in minor versions, so treat one you do not know
like `unknown`. It is null for identifications from before it existed, and `kindSource`
says where it came from. `vpn` is a VPN company's own address. `shared` means many browsers
used the identification's own address on your pages in the last 24 hours (a school, an
office, a mobile operator), with `sharedVisitors24h` and `sharedAccounts24h` as "at least"
counts (1, 2, 5, 10, 100 or 1000). `lookAlikeMatching: false` means this computer was
recognised only by its own key, cookie or stored id, never because it looks like another
one. `proxy` means the address was on public proxy lists in the last 30 days (often a resold
home line). Of these, only a VPN (`vpn`) and a proxy (`proxy`, or `kind` `proxy`) add a
little to the suspect score; the rest is context. All are absent from older servers.
`DEVICE_RISK_NETWORK_KINDS` lists the kinds this version knows.

Touchque uses the IP2Proxy LITE database for [proxy and VPN detection](https://www.ip2location.com).
This site or product includes IP2Proxy LITE data available from https://lite.ip2location.com.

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

## Bot check

Many bots never run your page's script (ChatGPT-User, GPTBot, link previews, curl,
scripts), so check the request itself from your server. Touchque answers which bot it
is, whether that identity is proven (its operator's signature, published addresses or
reverse DNS, all checked on Touchque's own servers) and what it would do.

```typescript
app.post('/sign-in', async (req, res) => {
  const r = await deviceRisk.botCheck(req).catch(() => null); // an error is not a bot: go on without it
  if (r?.suggestion === 'block') return res.status(403).end(); // a spoofed bot name: your call
  if (r?.suggestion === 'challenge') return askForEmailCode(); // an AI agent that only names itself, or undeclared automation
  // r.bot: { result, category, provider: 'OpenAI', name: 'ChatGPT-User', identity, verifiedBy, confidence, rule, reasons }
  // r.network: { asn, asnOrg, countryCode, hosting }, r.rulesVersion
});
```

- Pass the Express (or Node) request as it is: `req.ip`, the URL from protocol + host +
  `originalUrl`, `req.rawHeaders` in order. Behind a proxy or load balancer, set
  Express's `trust proxy` so `req.ip` is the visitor's, or pass `botCheck(req, { ip })`.
  Other frameworks: `botCheck({ ip, headers, method, url })` with `headers` as
  `[name, value]` pairs in the order received (`[]` for a request that had none).
- `httpVersion` and `tls` go only when you pass what your edge saw
  (`botCheck(req, { httpVersion: '2', tls: { ja4 } })`), never your server's own
  connection: behind a proxy that is the proxy's, not the visitor's.
- Sent: the address, the headers in order, the method and the host and path (never the
  query string). `Authorization`, `Cookie`, `Proxy-Authorization`, `X-Api-Key` and
  `Set-Cookie` go with empty values. Touchque keeps nothing of it beyond short-lived
  keyed-hash counters. `toDeviceRiskBotCheckBody(req)` shows exactly what is sent.
- `bot.identity`: `verified` (proven, see `verifiedBy`), `unverified` (a spoofed name: its
  operator publishes a way to check, and the check failed) or `claimed` (no way to check,
  or not right now). `suggestion` (`allow`, `block`, `challenge`) is advice in shadow:
  Touchque never enforces it.
- What a visitor sends never makes the call fail: the first 100 headers are sent, names cut
  to 128 characters and values to 4096, the body kept under 32 KB, and `truncated: true`
  tells Touchque. No visitor address throws a `TouchqueConfigError` before anything is sent.

## Webhooks

`DeviceRiskWebhookEvents.DEVICE_RISK_SIGNAL` and `DEVICE_RISK_ALERT` are the `event`
values of Touchque's Device risk webhooks. Verify a webhook's signature with your
Touchque server SDK (`@touchque/node`) before reading it.

## Errors

- `TouchqueConfigError`: a bug in your code (a wrong `event`, a card number, a bad
  requestId for `getEvent`, no visitor address for `botCheck`), thrown before any request.
- `TouchqueAPIError` (`status`, `code`, `caseCode`): Touchque answered with an error,
  e.g. 409 `device_risk_off`. `TouchqueFeatureNotInPlanError`,
  `TouchqueFeatureReadOnlyError` and `TouchqueFeatureOffError` (all `TouchqueFeatureError`,
  `feature: 'device_risk'`) when your organization cannot use Device risk here.
- `TouchqueNetworkError`: the request never reached Touchque (generally safe to retry).

### Case codes and request ids

Every `TouchqueAPIError` carries two ids, 5xx errors included:

- `err.caseCode`: the code to show your end user, e.g. "Something went wrong. Tell support: OR-7K2P-9QXM". A 5xx answer
  carries an error case code (`TQ-…` or `OR-…`); a refusal carries its "Why?" code (`K7P-2QX`). It may be undefined.
- `err.requestId`: the call's `X-Request-Id` (not an identification's `requestId`). Log it with your own error.

Your team can search both in the Touchque dashboard (Reports → Errors). Every API request sends `X-Request-Id`: pass `requestId: () => yourIncomingRequestId` in the config
to reuse your own id (1-64 of `A-Z a-z 0-9 . _ -`), otherwise the SDK sends `rq_` and 16 random characters.
A `TouchqueNetworkError` carries the `requestId` it sent.

```ts
try {
  result = await deviceRisk.check(requestId, { event: 'sign_in', externalUsername });
} catch (err) {
  if (err instanceof TouchqueAPIError) {
    logger.error({ requestId: err.requestId, caseCode: err.caseCode, status: err.status }, 'Touchque call failed');
  }
  throw err;
}
```

## License

MIT
