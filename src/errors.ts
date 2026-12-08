// src/errors.ts
// Error classes: the same names and behaviour as in @touchque/node, so code
// that already catches Touchque errors reads these the same way.

import { TouchqueErrorData } from './types';

/**
 * Base error class for all Touchque SDK errors.
 */
export class TouchqueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TouchqueError';
  }
}

/**
 * Thrown when the Touchque API returns a non-2xx HTTP response.
 * Contains the HTTP status code and the raw API error data.
 */
export class TouchqueAPIError extends TouchqueError {
  public readonly status: number;
  public readonly code: string | undefined;
  public readonly data: TouchqueErrorData;
  /**
   * The code to show the user ("Tell support: OR-7K2P-9QXM"): a refusal's "Why?" case code
   * (`K7P-2QX`), or a 5xx error's case code (`TQ-…`, `OR-…`); undefined when the answer has none.
   */
  public readonly caseCode: string | undefined;
  /** The call's `X-Request-Id` (Touchque's, else the one the SDK sent): log it; searchable in the dashboard. */
  public readonly requestId: string | undefined;

  constructor(status: number, data: TouchqueErrorData) {
    const message = data.message || data.error || `Touchque API Error: HTTP ${status}`;
    super(message);
    this.name = 'TouchqueAPIError';
    this.status = status;
    this.code = data.code;
    this.data = data;
    this.caseCode = typeof data.caseCode === 'string' ? data.caseCode : undefined;
    this.requestId = typeof data.requestId === 'string' ? data.requestId : undefined;
  }
}

/**
 * The organization behind your workspace cannot use this feature here (HTTP
 * 403). `reason`:
 * - `not_in_plan` — the feature is not in its plan (`feature_not_in_plan`): an
 *   owner or admin adds it in the Touchque dashboard;
 * - `read_only` — it is being turned off (`feature_read_only`): reads still
 *   work for 14 days, changes are refused;
 * - `off` — it is switched off on this Touchque deployment (`feature_off`).
 * `feature` is the catalog id (`device_risk`).
 * Extends TouchqueAPIError, so existing `catch` blocks still see it; catch one
 * of the three subclasses to tell them apart.
 */
export class TouchqueFeatureError extends TouchqueAPIError {
  public readonly feature: string | undefined;
  public readonly reason: 'not_in_plan' | 'read_only' | 'off';

  constructor(status: number, data: TouchqueErrorData, reason: 'not_in_plan' | 'read_only' | 'off') {
    super(status, data);
    this.name = 'TouchqueFeatureError';
    this.feature = typeof data.feature === 'string' ? data.feature : undefined;
    this.reason = reason;
  }
}

/** `feature_not_in_plan`: the feature is not in the organization's plan. */
export class TouchqueFeatureNotInPlanError extends TouchqueFeatureError {
  constructor(status: number, data: TouchqueErrorData) {
    super(status, data, 'not_in_plan');
    this.name = 'TouchqueFeatureNotInPlanError';
  }
}

/** `feature_read_only`: the feature is being turned off; reads work, changes are refused. */
export class TouchqueFeatureReadOnlyError extends TouchqueFeatureError {
  constructor(status: number, data: TouchqueErrorData) {
    super(status, data, 'read_only');
    this.name = 'TouchqueFeatureReadOnlyError';
  }
}

/** `feature_off`: the feature is switched off on this Touchque deployment. */
export class TouchqueFeatureOffError extends TouchqueFeatureError {
  constructor(status: number, data: TouchqueErrorData) {
    super(status, data, 'off');
    this.name = 'TouchqueFeatureOffError';
  }
}

/** The API error for an answer: a TouchqueFeatureError subclass for the three feature codes, else TouchqueAPIError. */
export function apiError(status: number, data: TouchqueErrorData): TouchqueAPIError {
  switch (data.error) {
    case 'feature_not_in_plan': return new TouchqueFeatureNotInPlanError(status, data);
    case 'feature_read_only': return new TouchqueFeatureReadOnlyError(status, data);
    case 'feature_off': return new TouchqueFeatureOffError(status, data);
    default: return new TouchqueAPIError(status, data);
  }
}

/**
 * Thrown when a request never reached Touchque at all — no HTTP response
 * was received (connection refused, DNS failure, client-side timeout).
 * Distinct from TouchqueAPIError, which means Touchque DID respond, just
 * with a non-2xx status. A TouchqueNetworkError is generally safe to
 * retry; a TouchqueAPIError often is not (e.g. a validation error will
 * fail again identically).
 */
export class TouchqueNetworkError extends TouchqueError {
  public readonly code: string | undefined;
  /** The `X-Request-Id` the SDK sent, when the request got that far: log it. */
  public readonly requestId: string | undefined;

  constructor(message: string, code?: string, requestId?: string) {
    super(`Touchque: network request failed${code ? ` (${code})` : ''} — ${message}`);
    this.name = 'TouchqueNetworkError';
    this.code = code;
    this.requestId = requestId;
  }
}

/**
 * Thrown when the SDK is misconfigured or called with input that is a bug in
 * your code (a wrong event, a card number): before any request is sent.
 */
export class TouchqueConfigError extends TouchqueError {
  constructor(message: string) {
    super(`Touchque Config Error: ${message}`);
    this.name = 'TouchqueConfigError';
  }
}
