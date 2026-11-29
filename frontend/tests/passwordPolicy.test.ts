import { afterEach, expect, it, vi } from 'vitest';
import { setIdentity } from '../src/services/vpn/api';
import {
  getPasswordPolicy,
  missingPasswordTypes,
  passwordLengthFailure,
  passwordPolicyMinimum,
  requiredPasswordTypes,
  savePasswordPolicy,
} from '../src/services/vpn/passwordPolicy';

const policy = {
  minimumLength: 9,
  requireUppercase: false,
  requireLowercase: false,
  requireDigit: false,
  requireSymbol: false,
  revision: 1,
};

afterEach(() => {
  setIdentity(null);
  vi.unstubAllGlobals();
});

it('uses Unicode code points for the minimum and UTF-16 units for the maximum', () => {
  expect(passwordLengthFailure('😀'.repeat(8), 9)).toBe('minimum');
  expect(passwordLengthFailure('😀'.repeat(9), 9)).toBeNull();
  expect(passwordLengthFailure('😀'.repeat(64), 9)).toBeNull();
  expect(passwordLengthFailure('😀'.repeat(65), 9)).toBe('maximum');
});

it('uses the configured minimum exactly, including a value below the default', () => {
  expect(passwordLengthFailure('', passwordPolicyMinimum)).toBe('minimum');
  expect(passwordLengthFailure('😀', passwordPolicyMinimum)).toBeNull();
  expect(passwordLengthFailure('123456', 7)).toBe('minimum');
  expect(passwordLengthFailure('1234567', 7)).toBeNull();
});

it('matches Unicode letter, decimal digit, punctuation and symbol categories', () => {
  expect(requiredPasswordTypes(policy)).toEqual([]);
  const strict = {
    ...policy,
    requireUppercase: true,
    requireLowercase: true,
    requireDigit: true,
    requireSymbol: true,
  };
  expect(missingPasswordTypes('Дё٥。', strict)).toEqual([]);
  expect(missingPasswordTypes('Дё٥😀', strict)).toEqual([]);
  expect(missingPasswordTypes('Дё٥ ', strict)).toEqual(['requireSymbol']);
  expect(missingPasswordTypes('密码Ⅰ ', strict)).toEqual(
    requiredPasswordTypes(strict),
  );
});

it('reads and updates policy with version and admin CSRF protection', async () => {
  const fetch = vi
    .fn()
    .mockImplementation(async () =>
      Response.json({ success: true, data: policy }),
    );
  vi.stubGlobal('fetch', fetch);
  setIdentity({
    id: '1',
    username: 'synthetic',
    role: 'Admin',
    csrfToken: 'synthetic-csrf',
  });
  const { signal } = new AbortController();
  expect(await getPasswordPolicy(signal)).toEqual(policy);
  const draft = { ...policy, minimumLength: 7, requireSymbol: true };
  await savePasswordPolicy(draft);
  expect(fetch).toHaveBeenNthCalledWith(
    1,
    '/api/admin/v1/settings/password-policy',
    expect.objectContaining({ method: 'GET', signal }),
  );
  expect(fetch).toHaveBeenNthCalledWith(
    2,
    '/api/admin/v1/settings/password-policy',
    expect.objectContaining({
      method: 'PUT',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'synthetic-csrf' }),
      body: JSON.stringify(draft),
    }),
  );
});
