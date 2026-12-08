// src/types.ts
// All TypeScript types of the Touchque Device Risk Node.js SDK.
// Source of truth for the shapes: the Touchque API's OpenAPI document (Device risk).

export interface TouchqueDeviceRiskConfig {
  /** Your Touchque API key (starts with `tq_`). */
  apiKey: string;
  /** Your Touchque API secret. */
  apiSecret: string;
  /**
   * Optional base URL override (default: https://api.touchque.com, or the
   * TQ_API_URL environment variable). Must be `https://` unless it points at
   * localhost: the SDK refuses plaintext `http://` to any other host so the
   * API key and signature are never sent in the clear.
   */
  baseUrl?: string;
  /** Request timeout in ms (default: 10000). */
  timeout?: number;
  /**
   * Your own request id for the current call, sent as `X-Request-Id` so Touchque's error
   * reports and your logs share one id. Called once per API request; return your incoming
   * request's id (1-64 of `A-Z a-z 0-9 . _ -`). When it is absent, returns nothing or returns
   * an invalid id, the SDK sends `rq_` and 16 random characters.
   */
  requestId?: () => string | null | undefined;
}

export interface TouchqueErrorData {
  error?: string;
  message?: string;
  code?: string;
  /** Seconds to wait before retrying (429). */
  retryAfter?: number;
  /**
   * The code to show the user: a refusal's "Why?" case code (`K7P-2QX`), or on a 5xx the
   * error's case code (`TQ-7K2P-9QXM`, `OR-7K2P-9QXM`) that Touchque support looks up.
   */
  caseCode?: string;
  /** The `X-Request-Id` of the call: Touchque's answer header, else a 5xx body's, else the one sent. Log it. */
  requestId?: string;
  /** The feature a `feature_not_in_plan` / `feature_read_only` / `feature_off` refusal is about (`device_risk`). */
  feature?: string;
}

/**
 * `event` values of Touchque's event webhooks that are about Device risk
 * (same `callbackUrl` as your other Touchque webhooks). Verify the webhook's
 * signature with your Touchque server SDK. Ignore types you do not know.
 */
export const DeviceRiskWebhookEvents = {
  /** An identification or a check raised a signal that asks for more (enforced or in shadow). Never a trait. */
  DEVICE_RISK_SIGNAL: 'DEVICE_RISK_SIGNAL',
  /** An alert rule of the workspace went off (a sign-up burst, many accounts, a tampered-browser spike). */
  DEVICE_RISK_ALERT: 'DEVICE_RISK_ALERT',
} as const;

export type DeviceRiskWebhookEvent = (typeof DeviceRiskWebhookEvents)[keyof typeof DeviceRiskWebhookEvents];

/** The page a device report comes from. Device risk is for these pages only. */
export type DeviceRiskEvent = 'sign_in' | 'sign_up' | 'password_reset' | 'approval';

/** How the visitor was recognised: its device-bound key, its first-party cookie, its stored id, its traits, or a first sight. */
export type DeviceRiskMatchedBy = 'key' | 'fpc' | 'sid' | 'traits' | 'new';

/** `check(requestId, options)`: everything but the page's requestId. */
export interface DeviceRiskCheckRequest {
  /** Instead of a requestId: the page's report (`deviceRisk.collect()` in `@touchque/device-risk`), relayed untouched. */
  deviceRisk?: string | null;
  /** What the page is (default `'sign_in'`). */
  event?: DeviceRiskEvent;
  /** The account the page is for, when there is one (accounts per visitor). One account per identification. */
  externalUsername?: string;
  /** The end user's address; default: the address the browser identified from. */
  clientIp?: string;
}

export interface DeviceRiskCheckOptions {
  /**
   * The page's identification: the `touchque_request_id` form field the
   * script tag fills, or `identify()` in `@touchque/device-risk`. As it
   * came: missing or empty is answered `report: 'missing'`.
   */
  requestId?: string | null;
  /** Or the page's report (`collect()` in `@touchque/device-risk`), relayed untouched. */
  deviceRisk?: string | null;
  /** What the page is (default `'sign_in'`). */
  event?: DeviceRiskEvent;
  /** The account the page is for, when there is one (accounts per visitor). One account per identification. */
  externalUsername?: string;
  /** The end user's address; default: the address the browser identified from. */
  clientIp?: string;
}

/** A device signal. Each one only ever asks for more; none blocks. */
export interface DeviceRiskSignal {
  /**
   * `device_tampered`, `device_virtual`, `device_geo_mismatch`, `device_many_accounts`,
   * `device_signup_burst`, `device_id_resets`, `device_many_countries`, `device_wrong_site`,
   * `device_report_replayed`, `device_private_window` (context only), `device_step_up_by_admin`,
   * `device_identification_missing` (the page sent no identification, or one that does not verify),
   * `device_pointer_synthetic` (the pointer or a finger moved like software), `device_new_storage_burst`
   * and `device_network_signup_burst` (many new browsers, or sign-ups, in a day on this network from
   * devices like this one: phones, or identical computers where look-alikes are not joined),
   * `device_input_synthetic` (typed or clicked like software) and `device_ai_agent` (an AI agent or
   * bot by its own signature or user agent, or an AI agent's marks on the page it drives); these two
   * ask for a number-matched step-up only, never a block. The abuse codes your server's activity raised
   * (`abuse_card_testing`…, see `activity()`) are carried for 24 hours too. New codes are added in
   * minor versions.
   */
  code: string;
  text: string;
  /** What a step-up for it should be; `none`: context only. */
  strength: 'number_match' | 'passkey' | 'none';
  /** Scored now; false: reported only (shadow) until Touchque enforces it. */
  enforced?: boolean;
  evidence?: Record<string, unknown>;
}

/** The visitor as the API shows it: coarse labels only. */
export interface DeviceRiskVisitor {
  firstSeenAt: string;
  lastSeenAt: string;
  seenCount: number;
  /** Your admin's mark. */
  status: 'none' | 'trusted' | 'step_up';
  /**
   * The mark actually applied to this identification: `step_up` always, `trusted` only when the
   * browser matched by its stored key or id (never by traits); null when none applied. Absent from
   * older servers.
   */
  mark?: 'trusted' | 'step_up' | null;
  labels: Record<string, unknown>;
  matchedBy?: DeviceRiskMatchedBy;
  sealed?: boolean;
}

/**
 * The kind of network an address is on, from its network (ASN) and Touchque's own lists:
 * `residential` (a home or office line; a provider that serves homes, offices and mobile on one
 * network is `residential` with kindSource `mixed`), `mobile_carrier`, `education` (a school or
 * university), `business` (a company or an institution), `public_wifi`, `hosting`, `proxy` (a
 * proxy company's own network), `vpn` (a VPN company's own network), `tor`, `relay` (Apple's
 * iCloud Private Relay) or `unknown`. A VPN, hosting, a proxy company, Tor and a relay always win
 * over a place.
 *
 * An open list: new values may be added in minor versions. They come through as they are (the
 * type takes any string), so treat a value you do not know like `unknown`.
 */
export type DeviceRiskNetworkKind =
  | 'residential'
  | 'mobile_carrier'
  | 'education'
  | 'business'
  | 'public_wifi'
  | 'hosting'
  | 'proxy'
  | 'vpn'
  | 'tor'
  | 'relay'
  | 'unknown'
  | (string & {});

/**
 * Where `network.kind` came from: `address` (an address list: Tor, the relay, a cloud's published
 * ranges), `network` (Touchque's list of networks), `mixed` (a provider of homes, offices and mobile
 * on one network), `network_open` (an open community network anyone can join, such as Freifunk or
 * NYC Mesh: `public_wifi`, never treated as a school, company or Wi-Fi place) or `name` (the
 * operator's name only: shown, never used for a decision). New values may be added in minor versions.
 */
export type DeviceRiskNetworkKindSource = 'address' | 'network' | 'mixed' | 'network_open' | 'name' | (string & {});

/** The address as the risk engine saw it for an event: the place (never coordinates), the operator, the kind of network. */
export interface DeviceRiskNetwork {
  countryCode: string | null;
  region: string | null;
  city: string | null;
  /** How far off the place can be. */
  accuracyKm: number | null;
  timeZone: string | null;
  asn: number | null;
  /** The network operator. */
  asnOrg: string | null;
  /**
   * `hosting`: a cloud or hosting network (scripts, proxies and many VPNs come from one);
   * `relay`: Apple's iCloud Private Relay, shared by many Apple users (never treated as a VPN,
   * hosting or a bad address). `kind` tells the kind of network in more detail.
   */
  type: 'isp' | 'hosting' | 'tor' | 'relay' | 'unknown';
  tor: boolean;
  hosting: boolean;
  hostingProvider: string | null;
  /**
   * The address was reported as a proxy in the last 30 days (public proxy lists). Context: often a
   * home or school line resold to a proxy network, so the visitor may not be using it; the suspect
   * score counts it little (`network_proxy`, 6 points). The proxy list includes IP2Proxy LITE data
   * available from https://lite.ip2location.com. Absent on older servers.
   */
  proxy?: boolean;
  /** The browser's clock is 2 h or more off the address's time zone: a VPN or proxy in another country. */
  timezoneMismatch: boolean | null;
  /**
   * The kind of network (an open list, see `DeviceRiskNetworkKind`). null: not classified (an
   * identification from before this field existed). It adds no points to the suspect score except
   * `vpn` and `proxy`. Absent on older servers.
   */
  kind?: DeviceRiskNetworkKind | null;
  /** Where `kind` came from; null with no kind. Absent on older servers. */
  kindSource?: DeviceRiskNetworkKindSource | null;
  /** A VPN company's own address (`kind` `vpn`; the suspect score's `network_vpn`, 10 points). null: not classified. Absent on older servers. */
  vpn?: boolean | null;
  /**
   * Many browsers used this address on your pages in the last 24 hours: 10 or more, or 5 or more
   * accounts from 3 or more browsers. Usually a school, an office, a cafe or a mobile operator;
   * sometimes one person with many private windows. Context only (`network_shared`, 0 points). It
   * describes the identification's own address: null when the answer is about another address, or
   * the address was not counted. Absent on older servers.
   */
  shared?: boolean | null;
  /**
   * At least this many browsers on the identification's own address on your pages in 24 hours: a
   * floor, one of 1, 2, 5, 10, 100 or 1000, never an exact count. null when not counted, or the
   * answer is about another address. Absent on older servers.
   */
  sharedVisitors24h?: number | null;
  /**
   * At least this many accounts on the identification's own address on your pages in 24 hours: a
   * floor, one of 1, 2, 5, 10, 100 or 1000. null when none or not counted, or the answer is about
   * another address. Absent on older servers.
   */
  sharedAccounts24h?: number | null;
  /**
   * `false`: this computer was recognised only by its own key, cookie or stored id, never because it
   * looks like another one: identical computers were in use on its address at the same time, or the
   * network is a school, company or public Wi-Fi network on Touchque's list (`network_look_alike_off`,
   * 0 points). `true`: look-alike matching was allowed. null: not decided (a phone, a tablet or
   * Safari, which are never matched by look-alike; no address; or the answer is about another
   * address). Absent on older servers.
   */
  lookAlikeMatching?: boolean | null;
}

/** The visitor's counts: the risk engine's (accounts, sign-ups, countries, stored-id resets) and Touchque's identifications. */
export interface DeviceRiskVelocity {
  accounts24h: number | null;
  accounts30d: number | null;
  signUps24h: number | null;
  countries24h: number | null;
  idResets7d: number | null;
  identifications1h: number | null;
  identifications24h: number | null;
}

/**
 * An automation tool or an AI agent whose marks were on the page: the automation tools
 * `selenium`, `playwright`, `puppeteer`, `phantomjs`, `nightmare` and `headless_chrome`, and the
 * AI agents `claude_agent` (the Claude app's browser or Claude in Chrome), `comet_agent`
 * (Perplexity Comet), `genspark_agent` (Genspark), `browser_use` (Browser Use), `stagehand`
 * (Stagehand) and `skyvern` (Skyvern). An AI agent drives the person's own browser. New tools are
 * added in minor versions.
 */
export type DeviceRiskBotTool =
  | 'selenium'
  | 'playwright'
  | 'puppeteer'
  | 'phantomjs'
  | 'nightmare'
  | 'headless_chrome'
  | 'claude_agent'
  | 'comet_agent'
  | 'genspark_agent'
  | 'browser_use'
  | 'stagehand'
  | 'skyvern';

/** What the risk engine found in the page's input summary. */
export type DeviceRiskBotInput =
  | 'insert_no_keys'
  | 'uniform_keys'
  | 'instant_keys'
  | 'center_press'
  | 'agent_pace';

/**
 * Why `bot.result` is what it is. Detected reasons come first, then the suspected ones.
 * - detected: `webdriver`, `headless`, `tool_<name>` (a `DeviceRiskBotTool`'s marks on the page,
 *   like `tool_playwright` or `tool_claude_agent`), `agent_verified`;
 * - moved, typed or paced like software: `pointer_synthetic`, `input_synthetic`, `agent_pace`;
 * - the browser's surroundings: `zero_window`, `headless_window` (headless Chrome's default
 *   window: an 800x600 screen and no browser frame around the page), `emulator` (an Android
 *   emulator that names itself in the graphics renderer);
 * - signs that software drives the page: `cdp` (the DevTools protocol attached: automation, an AI
 *   agent, or developer tools left open), `cdp_input` (a held mouse button with no pressure: only the
 *   protocol sends it), `input_no_focus` (a click or key into a page that was not in front),
 *   `insert_text_bulk` (text that arrived whole, no key pressed), `scripted_click` (a form sent
 *   with no click or key at all);
 * - `agent_unverified`, `agent_claimed`: an agent whose signature did not verify, or one that
 *   names itself by its user agent only;
 * - `soft_gpu` (software graphics), only next to another reason.
 * New reasons are added in minor versions.
 */
export type DeviceRiskBotReason =
  | 'webdriver'
  | 'headless'
  | 'pointer_synthetic'
  | 'zero_window'
  | 'headless_window'
  | 'emulator'
  | 'soft_gpu'
  | `tool_${DeviceRiskBotTool}`
  | 'agent_verified'
  | 'input_synthetic'
  | 'agent_pace'
  | 'cdp'
  | 'cdp_input'
  | 'input_no_focus'
  | 'insert_text_bulk'
  | 'scripted_click'
  | 'agent_unverified'
  | 'agent_claimed';

/** An AI agent or crawler that named itself on the identify request. */
export interface DeviceRiskBotAgent {
  provider: string | null;
  name: string | null;
  category: 'ai_agent' | 'ai_crawler' | 'search_crawler';
  /**
   * `verified`: a Web Bot Auth signature that verifies against the provider's published keys;
   * `unverified`: a signature that does not verify; `claimed`: the user agent only.
   */
  identity: 'verified' | 'unverified' | 'claimed';
}

/** One answer to "a bot?", summing up the signals (the risk engine still decides). */
export interface DeviceRiskBot {
  /**
   * `detected`: the browser says it is driven (webdriver, headless, an automation tool's or an AI
   * agent's marks on the page, a verified agent); `suspected`: signs that point that way (the pointer
   * moved or the keys were typed like software, a zero-size window, software graphics, the DevTools
   * protocol attached, a press with no pressure, a click or key into a page that was not in front,
   * text with no key pressed, a form sent with no click or key, an agent by its user agent only).
   */
  result: 'detected' | 'suspected' | 'not_detected';
  /** Detected reasons first, then the suspected ones. New reasons are added in minor versions. */
  reasons: DeviceRiskBotReason[];
  /**
   * `ai_agent`: an AI agent or bot by its own identity or its marks on the page, or a pause before every step;
   * `automation`: a driven browser (an automation tool's marks, webdriver, headless, a server's software graphics);
   * `script`: moved or typed like software in a browser that shows no driver. Absent on older servers.
   */
  type?: 'ai_agent' | 'automation' | 'script' | null;
  /**
   * The automation tools and AI agents whose marks were on the page (`claude_agent`: the Claude
   * app's browser or Claude in Chrome; `comet_agent`: Perplexity Comet). Absent on older servers.
   */
  tools?: DeviceRiskBotTool[];
  /** The agent that named itself (Web Bot Auth signature or user agent); null when none did. Absent on older servers. */
  agent?: DeviceRiskBotAgent | null;
  /** What the risk engine found in the page's input summary. Absent on older servers. */
  input?: DeviceRiskBotInput[];
}

/** One reason of the suspect score, its points and who proves it. */
export interface DeviceRiskSuspectReason {
  code: string;
  /** Negative for a known browser or a trusted mark. */
  points: number;
  /** `server`: Touchque saw it; `site`: your server reported it (`activity()`); `page`: the browser reported it; `brand`: your admin's mark. */
  by: 'server' | 'site' | 'page' | 'brand';
  text: string;
}

/**
 * The suspect score, in shadow: 0-100 with every reason. It decides nothing
 * yet; `wouldDo` is what it would ask for: `allow` (0-29), `number_match`
 * (30-59), `passkey` (60+). A sign-up or password reset at 80+ would block
 * only with a reason the server proved; an existing account's sign-in is
 * never blocked.
 */
export interface DeviceRiskSuspect {
  score: number;
  band: 'low' | 'medium' | 'high' | 'critical';
  wouldDo: 'allow' | 'number_match' | 'passkey' | 'block';
  mode: 'shadow';
  reasons: DeviceRiskSuspectReason[];
}

/**
 * Once a check names the account: did this account use the device before?
 * `known` this visitor served it; `likely` another of its visitors has the
 * same trait profile on the same network (the same device after its data was
 * cleared); `new` the account has other devices here, not this one; `first`
 * the account has none here yet. Two visitors are never joined on it.
 */
export interface DeviceRiskAccountDevice {
  status: 'known' | 'likely' | 'new' | 'first';
  /** `likely`: the account's visitor it looks like. */
  visitorId?: string;
  /** `known`: the account's first identification on it (in the retention). */
  since?: string;
}

/** `searchEvents(options)`: a date range (7 days by default, at most 90, within the retention) and any filters. */
export interface DeviceRiskSearchOptions {
  /** Start: a Date, `YYYY-MM-DD` (UTC) or an ISO time. Default: 7 days before `to`. */
  from?: Date | string;
  /** End: a Date, `YYYY-MM-DD` (UTC, the whole day) or an ISO time. Default: now. */
  to?: Date | string;
  /** Only identifications that raised this signal code. */
  signal?: string;
  /** true: only the ones that asked for more; false: only the others. */
  stepUp?: boolean;
  /** The page. */
  kind?: DeviceRiskEvent;
  /** The page's origin, like https://shop.example.com. */
  origin?: string;
  /** An address or a CIDR range ('203.0.113.0/24'). A filter only: no answer carries an address. */
  ip?: string;
  /** The account (externalUsername). */
  account?: string;
  visitorId?: string;
  requestId?: string;
  /**
   * The kind of network (`network.kind`). It matches only identifications classified since the
   * field exists: older ones have none. An unknown value is a 400 `invalid_network_kind`. Older
   * servers ignore it.
   */
  networkKind?: DeviceRiskNetworkKind;
  /**
   * true: only identifications whose own address was shared (`network.shared`); false: only the
   * ones counted and not shared. An identification that was not counted matches neither. Older
   * servers ignore it.
   */
  shared?: boolean;
  /** The previous page's `nextCursor`, as it came. */
  cursor?: string | null;
  /** 1 to 100, default 25. */
  limit?: number;
}

/** One identification in a search: no address and no raw trait. */
export interface DeviceRiskIdentification {
  requestId: string;
  at: string;
  visitorId: string;
  kind: DeviceRiskEvent;
  origin: string | null;
  externalUsername: string | null;
  country: string | null;
  network: DeviceRiskNetwork | null;
  confidence: number | null;
  matchedBy: DeviceRiskMatchedBy | null;
  sealed: boolean;
  stepUp: boolean;
  signals: Array<{ code: string; enforced: boolean }>;
  caseCode: string | null;
  bot: DeviceRiskBot | null;
  /** The suspect score (shadow). Absent on older servers. */
  suspect?: DeviceRiskSuspect | null;
}

/** One page of `searchEvents()`: pass `nextCursor` back until it is null. */
export interface DeviceRiskSearchResult {
  events: DeviceRiskIdentification[];
  nextCursor: string | null;
  from: string;
  to: string;
}

/** An identification as Touchque saw it (GET /device-risk/events/:requestId): trust this, never the page's copy. */
export interface DeviceRiskEventResult {
  requestId: string;
  /** `tqv_…`: this browser in your workspace only. */
  visitorId: string;
  confidence: number;
  matchedBy: DeviceRiskMatchedBy;
  sealed: boolean;
  purpose: DeviceRiskEvent;
  origin: string | null;
  country: string | null;
  createdAt: string;
  usedAt: string | null;
  externalUsername: string | null;
  visitor: DeviceRiskVisitor;
  facts: { codes: string[]; evidence: Record<string, unknown>; reset: boolean; twins: boolean; privateWindow: boolean };
  /** The risk engine's verdict (null before the engine answered). */
  verdict: { stepUp: boolean; wouldStepUp: boolean; requires: string; mode: string; signals: DeviceRiskSignal[]; caseCode: string | null } | null;
  network: DeviceRiskNetwork | null;
  velocity: DeviceRiskVelocity;
  bot: DeviceRiskBot;
  /** Did the account it was used for use this device before; null before an account is named. Absent on older servers. */
  accountDevice?: DeviceRiskAccountDevice | null;
  /** The suspect score (shadow). Absent on older servers. */
  suspect?: DeviceRiskSuspect | null;
}

export interface DeviceRiskCheckResult {
  /**
   * What the page had sent: `ok`; `replayed` (another account, or sent twice);
   * or no usable identification, which raises `device_identification_missing`:
   * `missing` (none or empty: the tag removed or blocked), `unknown` (made up,
   * or another workspace's), `expired` (over 15 minutes old), `invalid` (a
   * relayed report that cannot be read).
   */
  report: 'ok' | 'replayed' | 'missing' | 'unknown' | 'expired' | 'invalid';
  requestId: string | null;
  /** `tqv_…`: this browser in your workspace only. */
  visitorId: string | null;
  confidence: number | null;
  visitor: DeviceRiskVisitor | null;
  /** The risk engine's counts for this visitor. */
  counts: Record<string, number> | null;
  /** The address (never coordinates); null without one. */
  network: DeviceRiskNetwork | null;
  /** The visitor's counts; null without a usable identification. */
  velocity: DeviceRiskVelocity | null;
  /** One answer to "a bot?"; null without a usable identification. */
  bot: DeviceRiskBot | null;
  /** Did this account use this device before; null before an account is named (or from an older server). */
  accountDevice: DeviceRiskAccountDevice | null;
  /** The suspect score (shadow): decides nothing yet; null from an older server. */
  suspect: DeviceRiskSuspect | null;
  signals: DeviceRiskSignal[];
  /** Ask for more on this page (an emailed code, a passkey, a number-matched approval). Never a reason to refuse. */
  stepUp: boolean;
  /** A signal that asks was raised, enforced or not. */
  wouldStepUp: boolean;
  requires: 'none' | 'number_match' | 'passkey';
  /** `enforce` when at least one raised signal is enforced. */
  mode: 'shadow' | 'enforce';
  /** The engine's state for this check; `'unavailable'` when the risk engine could not be reached and the verdict is a safe default. */
  engine: string | null;
  /** "Why?": the decision record, opened by this code in the dashboard. */
  caseCode?: string;
}

// ── Activity: what a visitor did that your server saw ───────────────────────

/**
 * `payment_attempt` (a card payment; send `outcome` and `card`), `login_failed`,
 * `not_found` / `forbidden` (send `path`), `otp_sent` (send `phone`),
 * `code_failed` (a wrong coupon or gift-card code).
 */
export type DeviceRiskActivityType = 'payment_attempt' | 'login_failed' | 'not_found' | 'forbidden' | 'otp_sent' | 'code_failed';

/** `payment_attempt`: what the payment provider answered. */
export type DeviceRiskActivityOutcome = 'approved' | 'declined' | 'error';

/** The class of a `not_found` / `forbidden` path (only the class is counted). */
export type DeviceRiskPathClass = 'admin' | 'wordpress' | 'secrets' | 'source' | 'db_admin' | 'debug' | 'shell' | 'other';

/** The abuse codes an activity can raise. New codes are added in minor versions. */
export type DeviceRiskAbuseSignal =
  | 'abuse_card_testing'
  | 'abuse_card_shared'
  | 'abuse_login_failures'
  | 'abuse_probing'
  | 'abuse_otp_pumping'
  | 'abuse_code_guessing';

/** A card: its BIN and last 4 digits only. Never the card number. */
export interface DeviceRiskCard {
  /** The first 6 to 8 digits. */
  bin: string;
  /** The last 4 digits. */
  last4: string;
}

export interface DeviceRiskActivityOptions {
  type: DeviceRiskActivityType;
  /** The page's identification (the `touchque_request_id` field as it came). */
  requestId?: string | null;
  /** Or the visitor (`tqv_…`). */
  visitorId?: string | null;
  /** The visitor's address (its network is counted); required when neither id is known. */
  clientIp?: string | null;
  /** The account it was for (failed sign-ins on several accounts; a card on several accounts). At most 255 characters. */
  externalUsername?: string;
  /** `payment_attempt`: what the payment provider answered. */
  outcome?: DeviceRiskActivityOutcome;
  /** `payment_attempt`: the card as `{ bin, last4 }`. A card number is refused before anything is sent. */
  card?: DeviceRiskCard;
  /** `otp_sent`: the number the code went to (`+` and 6 to 15 digits). */
  phone?: string;
  /** `not_found` / `forbidden`: the path asked for (only its class is counted). At most 2048 characters. */
  path?: string;
}

export interface DeviceRiskActivityResult {
  /** false when Touchque's counters were not reachable (nothing failed). */
  recorded: boolean;
  /** The visitor it was counted for; null when only an address was given. */
  visitorId: string | null;
  /** `not_found` / `forbidden`: the class of the path. */
  pathClass?: DeviceRiskPathClass;
  /** The abuse codes this activity raised now (shadow: act on them yourself if you want, e.g. stop taking cards). */
  signals: DeviceRiskAbuseSignal[];
}

// ── Bot check: one visitor request, checked from your server ────────────────

/** The HTTP version of the visitor's request. */
export type DeviceRiskHttpVersion = '1.0' | '1.1' | '2' | '3';

/**
 * The visitor request's headers, as your server got them:
 * - `[name, value]` pairs in the order received (best: the order is a sign too);
 * - Node's `rawHeaders` as it is (`[name, value, name, value, …]`), also in order;
 * - an object `{ name: value }` (Node's `req.headers`), a Fetch API `Headers` or a `Map`:
 *   sent as an object, with the order unknown (a `Headers` sorts by name).
 */
export type DeviceRiskBotCheckHeaders =
  | Iterable<readonly string[]>
  | readonly string[]
  | { readonly [name: string]: string | number | readonly string[] | undefined };

/** What your edge saw of the visitor's TLS connection, when it can tell (Node alone cannot). */
export interface DeviceRiskBotCheckTls {
  /** The cipher suites the visitor offered, as your edge writes them. */
  ciphers?: string;
  /** The JA4 fingerprint of the visitor's TLS hello. */
  ja4?: string;
}

/** `botCheck(request)` from any framework: one visitor request as plain data. */
export interface DeviceRiskBotCheckRequest {
  /**
   * The visitor's IPv4 or IPv6 address, as your server saw it: behind a proxy or a
   * load balancer, the visitor's, not the proxy's. Required.
   */
  ip: string;
  /**
   * The visitor request's headers (see `DeviceRiskBotCheckHeaders`); `[]` for a request
   * that had none. Authorization, Cookie, Proxy-Authorization, X-Api-Key and Set-Cookie go
   * with empty values (their names stay, for the order). At most 100 are sent (the rest is
   * left out), a name is cut to 128 characters and a value to 4096, and `truncated: true`
   * says so.
   */
  headers: DeviceRiskBotCheckHeaders;
  /** The request method (`GET`, `POST`…); one that is not 1 to 16 letters is left out. */
  method?: string;
  /**
   * The full URL, like `https://shop.example.com/sign-in`, or its path. Only the host and
   * path are sent: the query string never leaves your server.
   */
  url?: string;
  /**
   * The HTTP version the visitor spoke to your edge, only when your edge (load balancer,
   * CDN) tells you: `'1.0'`, `'1.1'`, `'2'` or `'3'` (`'HTTP/2.0'` and `'h2'` read as `'2'`);
   * anything else is left out. Never your server's own: behind a proxy that is the proxy's
   * connection, not the visitor's.
   */
  httpVersion?: string;
  /** What your edge saw of the visitor's TLS, when it tells you: only `ciphers` and `ja4` are sent. */
  tls?: DeviceRiskBotCheckTls;
}

/**
 * The parts of a Node or Express request the bot check reads (Fastify's `request` and
 * Koa's `ctx` work too). An `IncomingMessage`, an Express `Request` and an HTTP/2
 * `Http2ServerRequest` fit it as they are.
 */
export interface DeviceRiskNodeRequest {
  /** The headers in the order received, `[name, value, name, value, …]`. */
  rawHeaders?: readonly string[];
  /** The headers by lowercase name: read only when `rawHeaders` is missing (order unknown). */
  headers?: { readonly [name: string]: string | readonly string[] | undefined };
  method?: string;
  /** The path and query string (the query string is never sent). */
  url?: string;
  /** Express: the path before any router mount, with the query string (never sent). */
  originalUrl?: string;
  /** Express: the visitor's address, with your `trust proxy` setting. Else the socket's address is used. */
  ip?: string;
  /** Express: `http` or `https`, with your `trust proxy` setting. */
  protocol?: string;
  /** HTTP/2: the scheme. */
  scheme?: string;
  /** HTTP/2: the host (an HTTP/2 request has no Host header). */
  authority?: string;
  socket?: { remoteAddress?: string; encrypted?: boolean } | null;
}

/** What `botCheck()` sends (`toDeviceRiskBotCheckBody()` shows it): the API's request. */
export type DeviceRiskBotCheckBody = {
  ip: string;
  /** `[name, value]` pairs in the order received, or an object when the order is unknown. */
  headers: Array<[string, string]> | Record<string, string>;
  method?: string;
  /** Host and path only. */
  url?: string;
  httpVersion?: DeviceRiskHttpVersion;
  tls?: DeviceRiskBotCheckTls;
  /** Set when headers were left out or cut to the API's limits (a sign in itself). */
  truncated?: true;
};

/**
 * `detected`: a bot for sure (it names itself, or it is an HTTP library or a headless
 * browser); `suspected`: signs point to automation; `not_detected`: none seen.
 */
export type DeviceRiskBotResult = 'detected' | 'suspected' | 'not_detected' | (string & {});

/**
 * What kind of bot. New kinds are added in minor versions and come through as they are
 * (the type takes any string for them).
 * - `ai_agent`: an AI agent doing a task for a person (it browses, fills in forms);
 * - `ai_assistant`: an AI assistant fetching a page a person asked about (ChatGPT-User);
 * - `ai_crawler`: collects pages for AI models (GPTBot);
 * - `ai_search`: indexes pages for an AI search engine (OAI-SearchBot);
 * - `search_crawler`: a search engine's crawler (Googlebot);
 * - `link_preview`: fetches a shared link to show its preview (facebookexternalhit);
 * - `seo`: an SEO tool; `monitoring`: an uptime or speed monitor; `archiver`: a web archive;
 *   `feed_reader`: an RSS or Atom reader; `security_scanner`: a vulnerability scanner;
 * - `http_client`: an HTTP library or command-line tool (curl, python-requests);
 * - `headless_browser`: a browser with no screen (HeadlessChrome);
 * - `automation`: other automation tools.
 */
export type DeviceRiskBotCategory =
  | 'ai_agent'
  | 'ai_assistant'
  | 'ai_crawler'
  | 'ai_search'
  | 'search_crawler'
  | 'link_preview'
  | 'seo'
  | 'monitoring'
  | 'archiver'
  | 'feed_reader'
  | 'security_scanner'
  | 'http_client'
  | 'headless_browser'
  | 'automation'
  | (string & {});

/**
 * Is the bot who it says it is?
 * - `verified`: yes, proven by its operator's own signature, published addresses or reverse DNS;
 * - `unverified`: a spoofed name. It claims a bot whose operator publishes a way to check,
 *   and that check failed (for example "ChatGPT-User" from an address OpenAI does not list);
 * - `claimed`: a name its operator gives no way to check, or one Touchque cannot check right now.
 */
export type DeviceRiskBotIdentity = 'verified' | 'unverified' | 'claimed' | (string & {});

/**
 * What proved the identity: `signature` (a Web Bot Auth signature, checked against the
 * operator's published keys), `ip_list` (an address the operator publishes), `reverse_dns`
 * (the address's name, confirmed both ways) or `asn` (the operator's own network).
 */
export type DeviceRiskBotVerifiedBy = 'signature' | 'ip_list' | 'reverse_dns' | 'asn' | (string & {});

export type DeviceRiskBotConfidence = 'high' | 'medium' | 'low' | (string & {});

/**
 * What Touchque would do, as advice in shadow: Touchque never enforces it, your server decides.
 * - `allow`: a verified bot, a declared crawler, assistant or other bot Touchque cannot
 *   check, or no bot;
 * - `block`: a spoofed name (identity `unverified`, or a signature that failed);
 * - `challenge`: an AI agent that only names itself (it acts for a person: ask that person,
 *   as a sign-in page's number-matched approval does), undeclared automation (an HTTP library,
 *   a headless browser, a browser claim that contradicts itself) or a suspected bot.
 */
export type DeviceRiskBotSuggestion = 'allow' | 'block' | 'challenge' | (string & {});

/** One sign the bot check saw. */
export interface DeviceRiskBotCheckReason {
  /** A stable code for your own rules and reports. New codes are added in minor versions. */
  code: string;
  /** One English sentence a fraud team reads. */
  text: string;
}

/** Which bot it is, and how sure Touchque is. */
export interface DeviceRiskBotCheckBot {
  result: DeviceRiskBotResult;
  /** What kind of bot; null when none was seen. */
  category: DeviceRiskBotCategory | null;
  /** Who runs it, like `OpenAI`; null when unknown. */
  provider: string | null;
  /** Its name, like `ChatGPT-User`; null when unknown. */
  name: string | null;
  /** `verified`, `unverified` (a spoofed name) or `claimed`; null when no bot named itself. */
  identity: DeviceRiskBotIdentity | null;
  /** What proved a `verified` identity; null otherwise. */
  verifiedBy: DeviceRiskBotVerifiedBy | null;
  confidence: DeviceRiskBotConfidence | null;
  /** The stable id of the rule that decided, like `directory.chatgpt_user` or `http_client.curl`; null when none did. */
  rule: string | null;
  /** Every sign seen, each with a sentence. */
  reasons: DeviceRiskBotCheckReason[];
}

/** The address's network, from Touchque's own data. */
export interface DeviceRiskBotCheckNetwork {
  asn: number | null;
  /** The network operator. */
  asnOrg: string | null;
  countryCode: string | null;
  /** A cloud or hosting network (scripts and many proxies come from one); null when unknown. */
  hosting: boolean | null;
}

/**
 * The bot check's answer. Fields and values a newer Touchque adds come through as they
 * are; this version of the SDK does not type them.
 */
export interface DeviceRiskBotCheckResult {
  bot: DeviceRiskBotCheckBot;
  /** null when Touchque cannot tell. */
  network: DeviceRiskBotCheckNetwork | null;
  /** Advice in shadow: Touchque never enforces it. */
  suggestion: DeviceRiskBotSuggestion;
  /** The version of Touchque's bot rules that answered, like `2026.11.25-1` (for your reports). */
  rulesVersion: string | null;
}
