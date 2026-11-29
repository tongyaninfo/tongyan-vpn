import { afterEach, expect, it, vi } from 'vitest';
import { validHost, type User } from '../src/services/vpn/api';
import {
  mailListPath,
  mailReasonLabel,
  mailStatusLabel,
  saveMailSettings,
  smtpConfigured,
  testMail,
  type EmailDraft,
} from '../src/services/vpn/notifications';
import { saveUser, userFields } from '../src/services/vpn/users';
import zh from '../src/locales/zh-CN';

it('distinguishes cancellation, throttling and configuration changes during a retry', () => {
  for (const errorCode of ['EMAIL_CONFIG_CHANGED', 'EMAIL_USER_CHANGED'])
    expect(mailStatusLabel({ status: 'suppressed', errorCode })).toBe(
      'mailCancelled',
    );
  expect(mailStatusLabel({ status: 'suppressed', errorCode: null })).toBe(
    'mailSuppressed',
  );
  expect(mailReasonLabel('EMAIL_CONFIG_CHANGED', 'suppressed')).toBe(
    'mailCancelledSettings',
  );
  expect(mailReasonLabel('EMAIL_CONFIG_CHANGED', 'retry')).toBe(
    'mailSmtpConfig',
  );
  expect(mailReasonLabel('EMAIL_USER_CHANGED', 'suppressed')).toBe(
    'mailRecipientChanged',
  );
});
it('explains an unavailable password from the delivery record and distinguishes unknown SMTP outcomes', () => {
  const passwordKey = mailReasonLabel('EMAIL_PASSWORD_UNAVAILABLE', 'failed');
  expect(passwordKey && zh[passwordKey]).toContain('投递时无法取得');
  expect(passwordKey && zh[passwordKey]).not.toContain('用户已保存');
  expect(mailReasonLabel('EMAIL_WORKER_INTERRUPTED', 'unknown')).toBe(
    'mailWorkerInterrupted',
  );
  expect(mailReasonLabel('SMTP_ACK_UNKNOWN', 'unknown')).toBe('mailUnknown');
  expect(mailReasonLabel('EMAIL_HOURLY_LIMIT', 'pending')).toBe(
    'mailHourlyError',
  );
  expect(mailReasonLabel('SMTP_NEW_UNKNOWN_ERROR', 'failed')).toBeNull();
});

afterEach(() => vi.unstubAllGlobals());
function response(status = 200, data: unknown = {}) {
  const fetch = vi.fn(async (_url: string, _request: RequestInit) =>
    Response.json({ success: status === 200, data }, { status }),
  );
  vi.stubGlobal('fetch', fetch);
  return fetch;
}
const settings: EmailDraft = {
  enabled: false,
  host: 'relay.example.test',
  port: 465,
  useSsl: true,
  tlsMode: 'implicit',
  senderEmail: 'vpn@example.test',
  username: '',
  senderName: '',
  subjectPrefix: '[VPN]',
  recipients: ['ops@example.test'],
  vpnLogins: true,
  adminLogins: true,
  loginSuccess: false,
  loginFailure: false,
  lock: false,
  unlock: false,
  successMinutes: 10,
  failureMinutes: 10,
  hourlyLimit: 60,
};
it('tests only a saved recipient and revision without transmitting credentials', async () => {
  const fetch = response();
  await testMail('ops@example.test', 42);
  const [url, req] = fetch.mock.calls[0];
  expect(url).toBe('/api/admin/v1/notifications/test');
  expect(JSON.parse(String(req.body))).toEqual({
    recipient: 'ops@example.test',
    revision: 42,
  });
});
it.each([
  429, 503,
])('keeps only the message id and stage on HTTP %i', async (status) => {
  response(status, {
    record: {
      id: '9007199254740993',
      status: 'retry',
      recipient: 'mail@example.test',
    },
    html: 'private details',
  });
  await expect(testMail('ops@example.test', 3)).rejects.toMatchObject({
    detail: { emailTest: { id: '9007199254740993', status: 'retry' } },
  });
});
it('clears credentials explicitly and omits stale passwords on plaintext transport', async () => {
  const fetch = response();
  await saveMailSettings(
    {
      ...settings,
      username: 'old',
      authorizationCode: 'test-input',
      useSsl: false,
      clearAuthorizationCode: true,
    },
    7,
  );
  const [url, req] = fetch.mock.calls[0];
  const body = JSON.parse(String(req.body));
  expect(url).toBe('/api/admin/v1/notifications/settings');
  expect(body).toMatchObject({
    username: '',
    revision: 7,
    clearAuthorizationCode: true,
  });
  expect(body).not.toHaveProperty('authorizationCode');
  expect(
    smtpConfigured({ ...settings, revision: 1, hasAuthorizationCode: false }),
  ).toBe(true);
  expect(
    smtpConfigured({
      ...settings,
      username: 'ops',
      revision: 1,
      hasAuthorizationCode: false,
    }),
  ).toBe(false);
});
it('encodes delivery filters with explicit Shanghai-time conversion', () => {
  const url = new URL(
    mailListPath({
      recipient: 'ops+vpn@example.test',
      from: '2026-11-23T08:30',
      status: 'accepted',
    }) ?? '',
    'https://test.invalid',
  );
  expect(url.searchParams.get('recipient')).toBe('ops+vpn@example.test');
  expect(url.searchParams.get('from')).toBe('2026-11-23T00:30:00.000Z');
  expect(
    mailListPath({ from: '2026-11-23T09:00', to: '2026-11-23T08:30' }),
  ).toBeNull();
});
it('defaults each edit to notify, preserves multiple memberships, and permits a blank email', async () => {
  const oldUser: User = {
    id: '42',
    revision: 5,
    username: 'member',
    role: 'User',
    enabled: true,
    groupIds: ['13', '24'],
    allowMultiLogin: true,
    allowIntraGroupAccess: false,
    allowCrossGroupAccess: true,
  };
  const fetch = response();
  expect(userFields()).toMatchObject({
    sendEmail: true,
    allowIntraGroupAccess: true,
    allowCrossGroupAccess: true,
  });
  expect(userFields(oldUser)).toMatchObject({
    sendEmail: true,
    email: '',
    password: '',
    groupIds: ['13', '24'],
    allowIntraGroupAccess: false,
    allowCrossGroupAccess: true,
  });
  await saveUser(
    { ...userFields(oldUser), groupIds: ['24', '37'], sendEmail: false, allowCrossGroupAccess: false },
    oldUser,
    '',
    false,
  );
  const [url, req] = fetch.mock.calls[0];
  const body = JSON.parse(String(req.body));
  expect(url).toBe('/api/admin/v1/users/42');
  expect(body).toMatchObject({
    email: null,
    sendEmail: false,
    revision: 5,
    groupIds: ['24', '37'],
    allowIntraGroupAccess: false,
    allowCrossGroupAccess: false,
  });
  expect(body).not.toHaveProperty('password');
  expect(userFields(oldUser).sendEmail).toBe(true);
});
it('accepts concrete VPN hosts, empty values and bare IPv6, and rejects URLs and wildcards', () => {
  for (const host of ['', 'vpn.example.test', '192.0.2.12', '2001:db8::10'])
    expect(validHost(host)).toBe(true);
  for (const host of [
    'https://vpn.example.test',
    'vpn.example.test:8443',
    'vpn.example.test/path',
    '*.example.test',
    'user@host',
    '192.0.2.999',
    '[2001:db8::10]',
    '0x7f000001',
    'fe80::1%en0',
  ])
    expect(validHost(host)).toBe(false);
});
