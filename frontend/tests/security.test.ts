import { afterEach, expect, it, vi } from 'vitest';
import { listPage, setIdentity } from '../src/services/vpn/api';
import {
  confirmedByListener,
  getLoginSecurityRule,
  getSecurityRule,
  getSecurityStatus,
  loginFailuresPath,
  releaseSecurityBan,
  saveLoginSecurityRule,
  saveSecurityRule,
  securityListPath,
  type SecurityStatus,
} from '../src/services/vpn/security';

const confirmed: SecurityStatus = {
  available: true,
  savedRuleRevision: 3,
  savedBanGeneration: 4,
  appliedRuleRevision: 3,
  appliedBanGeneration: 4,
  queueDepth: 0,
  writeFailures: 1,
  droppedEvents: 2,
  lastSuccessAt: null,
};

afterEach(() => {
  setIdentity(null);
  vi.unstubAllGlobals();
});

it('preserves a complete IPv6 filter and appends server pagination', async () => {
  const fetch = vi
    .fn()
    .mockResolvedValue(Response.json({ success: true, data: {} }));
  vi.stubGlobal('fetch', fetch);
  expect(securityListPath('blacklist', ' ')).toBe('/security/blacklist');
  expect(securityListPath('blacklist', ' 192.0.2.10 ')).toBe(
    '/security/blacklist?ip=192.0.2.10',
  );
  await listPage(securityListPath('events', ' 2001:DB8::1 '), 2, 20);
  expect(fetch).toHaveBeenCalledWith(
    '/api/admin/v1/security/events?ip=2001%3ADB8%3A%3A1&page=2&pageSize=20',
    expect.objectContaining({ method: 'GET' }),
  );
});

it('sends the loaded revision and the selected ban ID through the admin boundary', async () => {
  const fetch = vi
    .fn()
    .mockImplementation(async () => Response.json({ success: true, data: {} }));
  vi.stubGlobal('fetch', fetch);
  const signal = new AbortController().signal;
  const rule = { windowSeconds: 120, threshold: 5, revision: 3 };
  setIdentity({
    id: '1',
    username: 'synthetic',
    role: 'Admin',
    csrfToken: 'synthetic-csrf',
  });
  await getSecurityRule(signal);
  await getSecurityStatus(signal);
  await saveSecurityRule(rule);
  await releaseSecurityBan('9007199254740993');
  expect(fetch).toHaveBeenNthCalledWith(
    1,
    '/api/admin/v1/security/rule',
    expect.objectContaining({ signal }),
  );
  expect(fetch).toHaveBeenNthCalledWith(
    2,
    '/api/admin/v1/security/status',
    expect.objectContaining({ signal }),
  );
  expect(fetch).toHaveBeenNthCalledWith(
    3,
    '/api/admin/v1/security/rule',
    expect.objectContaining({
      method: 'PUT',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'synthetic-csrf' }),
      body: JSON.stringify(rule),
    }),
  );
  expect(fetch).toHaveBeenNthCalledWith(
    4,
    '/api/admin/v1/security/blacklist/9007199254740993/release',
    expect.objectContaining({
      method: 'POST',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'synthetic-csrf' }),
      body: JSON.stringify({ confirmed: true }),
    }),
  );
});

it('uses literal login filters, Shanghai times, and server pagination', async () => {
  const fetch = vi
    .fn()
    .mockResolvedValue(Response.json({ success: true, data: {} }));
  vi.stubGlobal('fetch', fetch);
  expect(loginFailuresPath({ username: ' ' })).toBe('/security/login-failures');
  expect(
    loginFailuresPath({ from: '2026-11-29T08:00', to: '2026-11-29T08:00' }),
  ).toBeNull();
  const path = loginFailuresPath({
    username: ' demo+_% ',
    ip: ' 2001:DB8::1 ',
    entry: 'vpn',
    from: '2026-11-29T08:00',
    to: '2026-11-29T09:00',
  });
  expect(path).not.toBeNull();
  if (!path) throw new Error('Missing login failures query');
  await listPage(path, 2, 20);
  const [url, init] = fetch.mock.calls[0];
  const request = new URL(url, 'https://console.invalid');
  expect(request.pathname).toBe('/api/admin/v1/security/login-failures');
  expect(Object.fromEntries(request.searchParams)).toEqual({
    username: 'demo+_%',
    ip: '2001:DB8::1',
    entry: 'vpn',
    from: '2026-11-29T00:00:00.000Z',
    to: '2026-11-29T01:00:00.000Z',
    page: '2',
    pageSize: '20',
  });
  expect(init.method).toBe('GET');
});

it('reads the login lockout rule and submits both thresholds with the loaded revision', async () => {
  const fetch = vi
    .fn()
    .mockImplementation(async () => Response.json({ success: true, data: {} }));
  vi.stubGlobal('fetch', fetch);
  const signal = new AbortController().signal;
  const rule = { accountThreshold: 8, sourceThreshold: 40, revision: 2 };
  setIdentity({
    id: '1',
    username: 'synthetic',
    role: 'Admin',
    csrfToken: 'synthetic-csrf',
  });
  await getLoginSecurityRule(signal);
  await saveLoginSecurityRule(rule);
  expect(fetch).toHaveBeenNthCalledWith(
    1,
    '/api/admin/v1/security/login-rule',
    expect.objectContaining({ method: 'GET', signal }),
  );
  expect(fetch).toHaveBeenNthCalledWith(
    2,
    '/api/admin/v1/security/login-rule',
    expect.objectContaining({
      method: 'PUT',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'synthetic-csrf' }),
      body: JSON.stringify(rule),
    }),
  );
});

it('keeps persisted changes pending until the listener has confirmed the matching counters', () => {
  expect(confirmedByListener(null, 'rule')).toBe(false);
  expect(confirmedByListener({ ...confirmed, available: false }, 'rule')).toBe(
    false,
  );
  expect(confirmedByListener(confirmed, 'rule')).toBe(true);
  expect(confirmedByListener(confirmed, 'rule', 4)).toBe(false);
  expect(confirmedByListener(confirmed, 'blacklist', 5)).toBe(false);
  expect(
    confirmedByListener({ ...confirmed, savedBanGeneration: 5 }, 'blacklist'),
  ).toBe(false);
  expect(
    confirmedByListener(
      { ...confirmed, savedBanGeneration: 5, appliedBanGeneration: 5 },
      'blacklist',
      5,
    ),
  ).toBe(true);
});
