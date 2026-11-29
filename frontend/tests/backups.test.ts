import { afterEach, expect, it, vi } from 'vitest';
import { setIdentity } from '../src/services/vpn/api';
import {
  backupFileFormat,
  downloadBackup,
  restoreBackup,
  uploadBackup,
} from '../src/services/vpn/backups';

afterEach(() => {
  vi.unstubAllGlobals();
  setIdentity(null);
});

it('uploads raw backup bytes with session protection, and restores the previewed revision only', async () => {
  const fetch = vi.fn(async (_url: string, _request: RequestInit) =>
    Response.json({ success: true, data: {} }),
  );
  vi.stubGlobal('fetch', fetch);
  setIdentity({
    id: '1',
    username: 'operator',
    role: 'Admin',
    csrfToken: 'qa-only',
  });
  const upload = new File([new Uint8Array([0, 1, 127, 255])], 'sample.SQLITE3');
  expect(backupFileFormat(upload.name)).toBe('sqlite');
  expect(backupFileFormat('sample.json.exe')).toBeUndefined();
  await uploadBackup(upload, 'sqlite');
  const [url, request] = fetch.mock.calls[0];
  expect(url).toBe('/api/admin/v1/settings/backups/import?format=sqlite');
  expect(request.body).toBe(upload);
  expect(request.headers).toMatchObject({
    'Content-Type': 'application/octet-stream',
    'X-CSRF-Token': 'qa-only',
  });
  await restoreBackup('17', {
    sha256: 'abc',
    targetRevision: 'r2',
    missingClientFiles: [],
    userCount: 1,
    groupCount: 0,
    title: 'QA',
    vpnPort: 443,
    format: 'sqlite',
  });
  expect(JSON.parse(String(fetch.mock.calls[1][1].body))).toEqual({
    sha256: 'abc',
    targetRevision: 'r2',
    confirmed: true,
  });
});

it('preserves a binary attachment and rejects an API error before starting a download', async () => {
  const bytes = new Uint8Array([0, 128, 255]);
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(new Response(bytes))
    .mockResolvedValueOnce(
      Response.json(
        { success: false, code: 'RESOURCE_MISSING' },
        { status: 404 },
      ),
    );
  vi.stubGlobal('fetch', fetch);
  const result = await downloadBackup('9');
  expect(new Uint8Array(await result.arrayBuffer())).toEqual(bytes);
  await expect(downloadBackup('9')).rejects.toMatchObject({
    status: 404,
    code: 'RESOURCE_MISSING',
  });
});
