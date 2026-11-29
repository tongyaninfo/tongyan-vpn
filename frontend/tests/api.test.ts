import { afterEach, expect, it, vi } from 'vitest';
import {
  ApiError,
  api,
  expandsLegacyFullTunnel,
  groupNetworkInput,
  parseVpnClientHost,
  readCertificateFiles,
  setIdentity,
  splitNetworkDraft,
  validVpnClientHost,
  vpnClientAddress,
  welcomeBannerLength,
  welcomeBannerLimit,
} from '../src/services/vpn/api';

it('sends the default IPv4 route in full mode and keeps split and excluded ranges independent', () => {
  const allowed = '10.20.0.0/16,192.0.2.12';
  const excluded = '192.0.2.14-192.0.2.17';
  expect(groupNetworkInput(true, allowed, excluded)).toEqual({
    allowedNetworks: ['0.0.0.0/0'],
    excludedRoutes: [excluded],
  });
  expect(groupNetworkInput(false, allowed, excluded).allowedNetworks).toEqual([allowed]);
  expect(groupNetworkInput(false, '  ').allowedNetworks).toEqual([]);
});

it('preserves explicit split drafts and keeps the fixed full-mode route out of a new split draft', () => {
  const legacy = { fullTunnel: true, allowedNetworks: ['192.0.2.0/24'] };
  const full = { fullTunnel: true, allowedNetworks: ['0.0.0.0/0'] };
  const split = { ...full, fullTunnel: false };
  expect(splitNetworkDraft(legacy)).toBe('192.0.2.0/24');
  expect(splitNetworkDraft(full)).toBe('');
  expect(splitNetworkDraft(split)).toBe('0.0.0.0/0');
  expect(expandsLegacyFullTunnel(legacy)).toBe(true);
  expect(expandsLegacyFullTunnel(full)).toBe(false);
  expect(expandsLegacyFullTunnel(split)).toBe(false);
});

it('counts group welcome text by Unicode code point after normalizing line endings', () => {
  const boundary = '👋'.repeat(496);
  expect(welcomeBannerLength(boundary)).toBe(welcomeBannerLimit);
  expect(welcomeBannerLength(`${boundary}好`)).toBe(welcomeBannerLimit + 1);
  expect(welcomeBannerLength(' 首行\r\n次行\r')).toBe(7);
  expect(welcomeBannerLength(' \t\n\u3000'.repeat(200))).toBe(0);
  expect(welcomeBannerLength()).toBe(0);
});

it('builds the client URL from the VPN port and a usable certificate name', () => {
  expect(vpnClientAddress('vpn.example.test', 443, 'admin.example.test')).toBe(
    'https://vpn.example.test',
  );
  expect(vpnClientAddress('2001:db8::2', 1443, 'localhost')).toBe(
    'https://[2001:db8::2]:1443',
  );
  expect(vpnClientAddress('*.example.test', 1443, 'vpn.example.test')).toBe(
    'https://vpn.example.test:1443',
  );
  expect(
    vpnClientAddress('*.example.test', 443, 'a.b.example.test'),
  ).toBeNull();
  expect(vpnClientAddress('*.example.test', 443, 'example.test')).toBeNull();
});

it('uses a public VPN port ahead of the listening port and formats IPv6 authorities', () => {
  expect(vpnClientAddress('vpn.example.test:443', 1443, 'localhost')).toBe('https://vpn.example.test');
  expect(vpnClientAddress('vpn.example.test.:00443', 1443, 'localhost')).toBe('https://vpn.example.test');
  expect(vpnClientAddress('192.0.2.12:65535', 443, 'localhost')).toBe('https://192.0.2.12:65535');
  expect(vpnClientAddress('[2001:db8::2]:443', 1443, 'localhost')).toBe('https://[2001:db8::2]');
  expect(vpnClientAddress('[2001:db8::2]:1443', 443, 'localhost')).toBe('https://[2001:db8::2]:1443');
  expect(vpnClientAddress('2001:db8::8443', 1443, 'localhost')).toBe('https://[2001:db8::8443]:1443');
  expect(parseVpnClientHost('  vpn.example.test:00001  ')).toEqual({ host: 'vpn.example.test', publicPort: 1 });
  expect(validVpnClientHost('  ')).toBe(true);
});

it('rejects invalid VPN authorities and ports without treating them as a client URL', () => {
  for (const host of [
    'https://vpn.example.test:8443',
    'vpn.example.test/path',
    'vpn.example.test?query',
    'vpn.example.test#fragment',
    'user@vpn.example.test:8443',
    '*.example.test:8443',
    'vpn.example.test:0',
    'vpn.example.test:65536',
    'vpn.example.test:000001',
    'vpn.example.test:+443',
    'vpn.example.test:４４３',
    'vpn.example.test:4.43',
    'vpn.example.test:',
    'vpn.example.test :443',
    '127.1:8443',
    '[2001:db8::2]',
    '[192.0.2.12]:8443',
    '[fe80::1%en0]:8443',
  ]) {
    expect(validVpnClientHost(host), host).toBe(false);
    expect(parseVpnClientHost(host), host).toBeNull();
  }
});

afterEach(() => {
  vi.unstubAllGlobals();
  setIdentity(null);
});
function reply(status: number, data: unknown) {
  const fetch = vi
    .fn()
    .mockResolvedValue(new Response(JSON.stringify(data), { status }));
  vi.stubGlobal('fetch', fetch);
  return fetch;
}
it('sends the in-memory CSRF token on same-origin administrative writes', async () => {
  const fetch = reply(200, { success: true, data: { disconnected: true } });
  setIdentity({
    id: '1',
    username: 'operator',
    role: 'Admin',
    csrfToken: 'synthetic-test',
  });
  await api('/sessions/5/disconnect', 'POST', {
    reason: 'unit test',
    confirmed: true,
  });
  expect(fetch).toHaveBeenCalledWith(
    '/api/admin/v1/sessions/5/disconnect',
    expect.objectContaining({
      credentials: 'same-origin',
      cache: 'no-store',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'synthetic-test' }),
    }),
  );
});
it('keeps daemon failures distinct from an empty session list', async () => {
  reply(503, {
    success: false,
    code: 'TUNNEL_UNAVAILABLE',
    message: 'Service unavailable',
    data: { reason: 'IPC_NOT_FOUND' },
  });
  await expect(api('/sessions')).rejects.toMatchObject({
    status: 503,
    code: 'TUNNEL_UNAVAILABLE',
    detail: { reason: 'IPC_NOT_FOUND' },
  });
});
it('rejects a fallback HTML page even with a successful HTTP status', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn().mockResolvedValue(new Response('<html/>', { status: 200 })),
  );
  await expect(api('/setup/status')).rejects.toBeInstanceOf(ApiError);
});

it('validates the private key extension when the file picker filter is bypassed', async () => {
  const cert = new File(['sample certificate'], 'site.crt');
  const wrong = new File(['sample key'], 'site.key.pem');
  const read = vi.spyOn(wrong, 'text');
  await expect(readCertificateFiles(cert, wrong)).rejects.toMatchObject({
    code: 'INVALID_KEY_EXTENSION',
  });
  expect(read).not.toHaveBeenCalled();
  await expect(
    readCertificateFiles(cert, new File(['sample key'], 'site.KEY')),
  ).resolves.toEqual({
    certificatePem: 'sample certificate',
    privateKeyPem: 'sample key',
  });
});
