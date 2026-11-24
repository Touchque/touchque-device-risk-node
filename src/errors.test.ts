import { describe, test, expect } from 'vitest';
import {
  TouchqueError,
  TouchqueAPIError,
  TouchqueConfigError,
  TouchqueNetworkError,
  TouchqueFeatureError,
  TouchqueFeatureNotInPlanError,
  TouchqueFeatureReadOnlyError,
  TouchqueFeatureOffError,
  apiError,
} from './errors';

describe('error classes', () => {
  test('TouchqueAPIError carries status/code/data and prefers message over error string', () => {
    const err = new TouchqueAPIError(401, { error: 'unauthorized', message: 'Invalid API key', code: 'AUTH_401' });
    expect(err).toBeInstanceOf(TouchqueError);
    expect(err.status).toBe(401);
    expect(err.code).toBe('AUTH_401');
    expect(err.message).toBe('Invalid API key');
  });

  test('TouchqueAPIError falls back to a generic message when no error/message field is present', () => {
    expect(new TouchqueAPIError(500, {}).message).toBe('Touchque API Error: HTTP 500');
  });

  test('TouchqueAPIError keeps the "Why?" case code', () => {
    expect(new TouchqueAPIError(409, { code: 'device_risk_off', caseCode: 'K7P-2QX' }).caseCode).toBe('K7P-2QX');
  });

  test('TouchqueConfigError and TouchqueNetworkError carry their message and code', () => {
    expect(new TouchqueConfigError('apiKey is required').message).toContain('apiKey is required');
    const net = new TouchqueNetworkError('connect ECONNREFUSED', 'ECONNREFUSED');
    expect(net.code).toBe('ECONNREFUSED');
    expect(net).not.toBeInstanceOf(TouchqueAPIError);
  });

  test('every error subclass sets `name` to its own class name', () => {
    expect(new TouchqueAPIError(500, {}).name).toBe('TouchqueAPIError');
    expect(new TouchqueConfigError('x').name).toBe('TouchqueConfigError');
    expect(new TouchqueNetworkError('x').name).toBe('TouchqueNetworkError');
  });
});

describe('feature errors', () => {
  test('apiError picks the typed error for each feature code and keeps TouchqueAPIError for the rest', () => {
    const notInPlan = apiError(403, { error: 'feature_not_in_plan', feature: 'device_risk', message: 'This feature is not part of your organization’s plan.' });
    expect(notInPlan).toBeInstanceOf(TouchqueFeatureNotInPlanError);
    expect(notInPlan).toBeInstanceOf(TouchqueFeatureError);
    expect(notInPlan).toBeInstanceOf(TouchqueAPIError);
    expect(notInPlan).toMatchObject({ status: 403, feature: 'device_risk', reason: 'not_in_plan', name: 'TouchqueFeatureNotInPlanError' });
    expect(apiError(403, { error: 'feature_read_only', feature: 'device_risk' })).toMatchObject({ reason: 'read_only', feature: 'device_risk' });
    expect(apiError(403, { error: 'feature_read_only' })).toBeInstanceOf(TouchqueFeatureReadOnlyError);
    expect(apiError(403, { error: 'feature_off', feature: 'device_risk' })).toBeInstanceOf(TouchqueFeatureOffError);
    const plain = apiError(403, { error: 'forbidden' });
    expect(plain).toBeInstanceOf(TouchqueAPIError);
    expect(plain).not.toBeInstanceOf(TouchqueFeatureError);
  });
});
