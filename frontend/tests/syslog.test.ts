import { afterEach, expect, it, vi } from 'vitest';
import routes from '../config/routes';
import { ApiError } from '../src/services/vpn/api';
import {
  reportUiDiagnostic,
  saveSyslog,
  type SyslogProtocol,
  testSyslog,
} from '../src/services/vpn/syslog';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

function mockServer() {
  const fetch = vi.fn(async (_url: string, _request: RequestInit) =>
    Response.json({ success: true, data: {} }),
  );
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

it.each([
  'udp',
  'tcp',
  'tls',
  'relp',
] satisfies SyslogProtocol[])('submits the revision and restricts certificate bypass to TLS for %s', async (protocol) => {
  const fetch = mockServer();
  await saveSyslog({
    enabled: true,
    host: ' log.example.test ',
    port: 6514,
    protocol,
    revision: 4,
    ignoreSslErrors: true,
    hostname: 'machine',
  });
  const [path, request] = fetch.mock.calls[0];
  expect(path).toBe('/api/admin/v1/settings/syslog');
  expect(request.method).toBe('PUT');
  expect(JSON.parse(String(request.body))).toEqual({
    enabled: true,
    protocol,
    host: 'log.example.test',
    port: 6514,
    revision: 4,
    ignoreSslErrors: protocol === 'tls',
  });
});

it('sends a single test for the saved revision without a browser-supplied destination', async () => {
  const fetch = mockServer();
  await testSyslog(8);
  expect(fetch.mock.calls).toHaveLength(1);
  const [path, request] = fetch.mock.calls[0];
  expect(path).toBe('/api/admin/v1/settings/syslog/test');
  expect(request.method).toBe('POST');
  expect(JSON.parse(String(request.body))).toEqual({ revision: 8 });
});

it.each(['unconfirmed', 'local-write', 'local-datagram', 'relp-ack'])(
  'keeps only the safe receipt when manual delivery returns 503 at stage %s',
  async (stage) => {
    const receipt = { eventId: '9007199254740993', occurredAt: '2026-11-22T13:01:02.1234567+00:00', stage };
    const fetch = vi.fn(async () => Response.json({
      success: false, code: 'SYSLOG_TEST_RECORD_FAILED', data: { ...receipt, reason: 'private', host: 'private' },
    }, { status: 503 }));
    vi.stubGlobal('fetch', fetch);
    const error = await testSyslog(8).catch((failure: ApiError) => failure);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).detail).toEqual({ syslogTest: receipt });
    expect(fetch).toHaveBeenCalledTimes(1);
  },
);

it.each([
  { eventId: 'private text' },
  { occurredAt: '2026-11-22' },
  { stage: 'arbitrary text' },
])('omits the full failure receipt when a field is invalid', async (invalid) => {
  const data = { eventId: '123', occurredAt: '2026-11-22T13:01:02Z', stage: 'unconfirmed', ...invalid };
  vi.stubGlobal('fetch', async () => Response.json({ success: false, data }, { status: 503 }));
  await expect(testSyslog(8)).rejects.toMatchObject({ detail: undefined });
});

it('reports only fixed page diagnostics and limits repeats without a timer or heartbeat', () => {
  vi.useFakeTimers();
  const fetch = mockServer();
  reportUiDiagnostic('/settings?unknown=1', 'render-failed');
  reportUiDiagnostic('/login', 'render-failed');
  reportUiDiagnostic('/settings', 'render-failed');
  reportUiDiagnostic('/settings', 'render-failed');
  vi.advanceTimersByTime(61_000);
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch.mock.calls[0][0]).toBe('/api/admin/v1/settings/syslog/ui');
  expect(JSON.parse(String(fetch.mock.calls[0][1].body))).toEqual({
    pageCode: 'settings',
    errorCode: 'render-failed',
  });
  reportUiDiagnostic('/settings', 'render-failed');
  expect(fetch).toHaveBeenCalledTimes(2);
});

const adminRoutes = routes.filter(
  (route) => route.component && !['/login', '/setup'].includes(route.path),
);
it.each(adminRoutes)('reports a fixed diagnostic code for the admin route $path', ({ path }) => {
  const fetch = mockServer();
  reportUiDiagnostic(path, 'ui-recoverable');
  expect(fetch).toHaveBeenCalledOnce();
  const nestedCodes: Record<string, string> = {
    '/settings/clients': 'client-downloads',
    '/settings/backups': 'settings-backups',
    '/settings/mcp': 'settings-mcp',
    '/security/events': 'security-events',
    '/security/login-failures': 'security-login-failures',
    '/security/blacklist': 'security-blacklist',
  };
  expect(JSON.parse(String(fetch.mock.calls[0][1].body))).toEqual({
    pageCode: nestedCodes[path] ?? path.slice(1),
    errorCode: 'ui-recoverable',
  });
});
