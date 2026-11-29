import { afterEach, expect, it, vi } from 'vitest';
import { setIdentity } from '../src/services/vpn/api';
import {
  type ClientDownload,
  getClientDownloads,
  hasEnabledClient,
  saveClientDownloads,
  validDownloadUrl,
} from '../src/services/vpn/clientDownloads';

afterEach(() => {
  vi.unstubAllGlobals();
  setIdentity(null);
});

it('only reserves an OS and architecture for another enabled client', () => {
  const older: ClientDownload = {
    os: 'windows',
    architecture: 'x86',
    fileName: 'older.msi',
    url: 'https://downloads.example.test/older.msi',
    enabled: false,
  };
  const current = { ...older, fileName: 'current.msi', enabled: true };
  expect(hasEnabledClient([older], 'windows', 'x86')).toBe(false);
  const catalog = [older, current];
  expect(hasEnabledClient(catalog, 'windows', 'x86')).toBe(true);
  expect(hasEnabledClient(catalog, 'windows', 'x86', older)).toBe(true);
  expect(hasEnabledClient(catalog, 'windows', 'x86', current)).toBe(false);
  expect(hasEnabledClient(catalog, 'windows', 'arm64')).toBe(false);
  expect(hasEnabledClient(catalog, 'linux', 'x86')).toBe(false);
});

it('uses the same versioned catalog for reading and writing', async () => {
  const item: ClientDownload = {
    os: 'linux',
    architecture: 'arm64',
    fileName: 'Client.AppImage',
    url: 'https://downloads.example.test/Client.AppImage',
    enabled: false,
  };
  const fetch = vi.fn(async (_url: string, _request: RequestInit) =>
    Response.json({ success: true, data: { revision: 7, items: [item] } }),
  );
  vi.stubGlobal('fetch', fetch);
  const settings = await getClientDownloads();
  await saveClientDownloads(settings.items, settings.revision);
  expect(
    fetch.mock.calls.map(([url, request]) => [url, request.method]),
  ).toEqual([
    ['/api/admin/v1/settings/client-downloads', 'GET'],
    ['/api/admin/v1/settings/client-downloads', 'PUT'],
  ]);
  expect(JSON.parse(String(fetch.mock.calls[1][1].body))).toEqual(settings);
});

it('submits the versioned settings before the original binary file with the session CSRF token', async () => {
  const item: ClientDownload = {
    os: 'windows',
    architecture: 'x86',
    fileName: '客户端 #1.msi',
    url: '',
    enabled: true,
    local: true,
  };
  const bytes = Uint8Array.from([0, 127, 255]);
  const file = new File([bytes], item.fileName);
  const saved = {
    revision: 5,
    items: [
      {
        ...item,
        url: `https://vpn.example.test/sharefile/${encodeURIComponent(file.name)}`,
      },
    ],
  };
  setIdentity({
    id: '1',
    username: 'operator',
    role: 'Admin',
    csrfToken: 'fixture',
  });
  const fetch = vi.fn(async (_url: string, _request: RequestInit) =>
    Response.json({ success: true, data: saved }),
  );
  vi.stubGlobal('fetch', fetch);
  expect(await saveClientDownloads([item], 4, file)).toEqual(saved);
  const [url, request] = fetch.mock.calls[0];
  expect(url).toBe('/api/admin/v1/settings/client-downloads');
  expect(request.method).toBe('PUT');
  expect(request.credentials).toBe('same-origin');
  const headers = new Headers(request.headers);
  expect(headers.get('X-CSRF-Token')).toBe('fixture');
  expect(headers.has('Content-Type')).toBe(false);
  const body = request.body as FormData;
  expect([...body.keys()]).toEqual(['settings', 'file']);
  expect(JSON.parse(String(body.get('settings')))).toEqual({
    revision: 4,
    items: [item],
  });
  const uploaded = body.get('file') as File;
  expect(uploaded.name).toBe(file.name);
  expect(new Uint8Array(await uploaded.arrayBuffer())).toEqual(bytes);
});

it('allows HTTPS object links and rejects ambiguous or credential-bearing URLs', () => {
  expect(
    validDownloadUrl(
      'https://downloads.example.test/Mac%20Client.dmg?version=2',
    ),
  ).toBe(true);
  for (const url of [
    'http://example.test/app',
    '/app',
    'https://',
    'javascript:alert(0)',
    'https://user@example.test/app',
    'https://@example.test/app',
    'https:///app',
    'https://example.test/bad%zz',
    'https://example.test/a b',
  ])
    expect(validDownloadUrl(url)).toBe(false);
});
