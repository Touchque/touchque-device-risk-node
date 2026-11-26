// src/index.ts
// Touchque Device Risk — Node.js server SDK
//
//   // .env: TQ_API_KEY=tq_…  TQ_API_SECRET=…
//   const { TouchqueDeviceRisk } = require('@touchque/device-risk-node');
//   const deviceRisk = new TouchqueDeviceRisk();
//   const r = await deviceRisk.check(req.body.touchque_request_id, { event: 'sign_up', externalUsername: email, clientIp: req.ip });
//   if (r.stepUp) askForEmailCode(); // never refuse on it alone
//
// The browser side is `@touchque/device-risk` (the script tag or identify()).

import { HttpClient, DEFAULT_BASE_URL } from './core/HttpClient';
import { DeviceRisk } from './DeviceRisk';
import { TouchqueDeviceRiskConfig } from './types';
import { TouchqueConfigError } from './errors';

export * from './types';
export * from './errors';
export * from './DeviceRisk';
export * from './botCheck';
export { DEFAULT_BASE_URL } from './core/HttpClient';

/** The SDK's version, as published on npm. */
export const VERSION = '1.1.0';

function resolveConfig(config: Partial<TouchqueDeviceRiskConfig>): TouchqueDeviceRiskConfig {
  const env = typeof process !== 'undefined' ? process.env : {};
  const resolved: TouchqueDeviceRiskConfig = {
    apiKey: config.apiKey ?? env.TQ_API_KEY ?? '',
    apiSecret: config.apiSecret ?? env.TQ_API_SECRET ?? '',
    baseUrl: config.baseUrl ?? env.TQ_API_URL ?? DEFAULT_BASE_URL,
    timeout: config.timeout,
  };
  if (!resolved.apiKey || !resolved.apiSecret) {
    throw new TouchqueConfigError('Set TQ_API_KEY and TQ_API_SECRET (or pass { apiKey, apiSecret }).');
  }
  return resolved;
}

/**
 * The Touchque Device Risk client: `check()`, `getEvent()`, `searchEvents()`,
 * `activity()` and `botCheck()`, signed with your Touchque API key and secret
 * (the same key your other Touchque SDKs use).
 */
export class TouchqueDeviceRisk extends DeviceRisk {
  /**
   * @param config - Optional. Falls back to the environment:
   *   TQ_API_KEY, TQ_API_SECRET, TQ_API_URL (default https://api.touchque.com).
   *
   * @example
   * const deviceRisk = new TouchqueDeviceRisk();                       // from the environment
   * const deviceRisk = new TouchqueDeviceRisk({ apiKey, apiSecret });  // explicit
   */
  constructor(config: Partial<TouchqueDeviceRiskConfig> = {}) {
    super(new HttpClient(resolveConfig(config)));
  }
}
