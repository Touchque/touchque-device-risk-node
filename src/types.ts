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
}

export interface TouchqueErrorData {
  error?: string;
  message?: string;
  code?: string;
  /** Seconds to wait before retrying (429). */
  retryAfter?: number;
  /** "Why?" case code of a refusal (`K7P-2QX`), to show the user. */
  caseCode?: string;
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
   * and `device_network_signup_burst` (many new browsers, or sign-ups, in a day from phones like this
   * one on this network), `device_input_synthetic` (typed or clicked like software) and
   * `device_ai_agent` (an AI agent or bot by its own signature or user agent); these two ask for a
   * number-matched step-up only, never a block. The abuse codes your server's activity raised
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
  labels: Record<string, unknown>;
  matchedBy?: DeviceRiskMatchedBy;
  sealed?: boolean;
}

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
  /** `hosting`: a cloud or hosting network (scripts, proxies and many VPNs come from one). */
  type: 'isp' | 'hosting' | 'tor' | 'unknown';
  tor: boolean;
  hosting: boolean;
  hostingProvider: string | null;
  /** The browser's clock is 2 h or more off the address's time zone: a VPN or proxy in another country. */
  timezoneMismatch: boolean | null;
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

/** An automation tool whose marks were on the page. */
export type DeviceRiskBotTool =
  | 'selenium'
  | 'playwright'
  | 'puppeteer'
  | 'phantomjs'
  | 'nightmare'
  | 'headless_chrome';

/** What the risk engine found in the page's input summary. */
export type DeviceRiskBotInput =
  | 'insert_no_keys'
  | 'uniform_keys'
  | 'instant_keys'
  | 'center_press'
  | 'agent_pace';

/** Why `bot.result` is what it is. Detected reasons come first, then the suspected ones. */
export type DeviceRiskBotReason =
  | 'webdriver'
  | 'headless'
  | 'pointer_synthetic'
  | 'zero_window'
  | 'soft_gpu'
  | `tool_${DeviceRiskBotTool}`
  | 'agent_verified'
  | 'input_synthetic'
  | 'agent_pace'
  | 'cdp'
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
  /** `detected`: the browser says it is driven (webdriver, headless, an automation tool's marks, a verified agent); `suspected`: the pointer moved or the keys were typed like software, a zero-size window, software graphics. */
  result: 'detected' | 'suspected' | 'not_detected';
  /** Detected reasons first, then the suspected ones. New reasons are added in minor versions. */
  reasons: DeviceRiskBotReason[];
  /**
   * `ai_agent`: an AI agent or bot by its own identity, or a pause before every step;
   * `automation`: a driven browser (an automation tool's marks, webdriver, headless, a server's software graphics);
   * `script`: moved or typed like software in a browser that shows no driver. Absent on older servers.
   */
  type?: 'ai_agent' | 'automation' | 'script' | null;
  /** The automation tools whose marks were on the page. Absent on older servers. */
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
