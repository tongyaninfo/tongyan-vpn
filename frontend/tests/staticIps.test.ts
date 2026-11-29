import { afterEach, expect, it, vi } from 'vitest';
import { setIdentity } from '../src/services/vpn/api';
import {
  csvTemplate,
  exportStaticIps,
  findStaticIpOptions,
  removeStaticIp,
  saveStaticIp,
  staticIpPath,
  staticIpRange,
  uploadStaticIps,
  validStaticIp,
} from '../src/services/vpn/staticIps';

afterEach(() => {
  vi.unstubAllGlobals();
  setIdentity(null);
});

it.each([
  ['192.168.98.0/24', '192.168.98.', '192.168.98.2', '192.168.98.254'],
  ['192.168.16.0/24', '192.168.16.', '192.168.16.2', '192.168.16.254'],
  ['192.168.98.0/23', '192.168.', '192.168.98.2', '192.168.99.254'],
  ['10.23.0.0/16', '10.23.', '10.23.0.2', '10.23.255.254'],
  ['192.168.98.128/25', '192.168.98.', '192.168.98.130', '192.168.98.254'],
  ['255.255.255.252/30', '255.255.255.', '255.255.255.254', '255.255.255.254'],
])('derives the address draft and range for %s', (pool, prefix, start, end) => {
  expect(staticIpRange(pool)).toMatchObject({ prefix, start, end });
  expect(validStaticIp(start, pool)).toBe(true);
  expect(validStaticIp(end, pool)).toBe(true);
});

it.each([
  '192.168.98.',
  '192.168.98.0',
  '192.168.98.1',
  '192.168.98.255',
  '192.168.99.42',
  '192.168.98.042',
  '192.168.98.256',
  ' 192.168.98.42',
  '::1',
  '192.168.98.42\n',
  '0xc0a8622a',
  '',
])('rejects an incomplete, reserved or noncanonical address %s', (value) => {
  expect(validStaticIp(value, '192.168.98.0/24')).toBe(false);
});

it('validates actual CIDR hosts when a range crosses octets', () => {
  expect(validStaticIp('192.168.99.0', '192.168.98.0/23')).toBe(true);
  expect(validStaticIp('192.168.98.255', '192.168.98.0/23')).toBe(true);
  expect(staticIpRange('192.168.99.0/23')).toBeUndefined();
});

it('uses matching list and export filters, member selectors and revision-aware writes', async () => {
  const fetch = vi.fn(async (_url: string, _options: RequestInit) =>
    Response.json({ success: true, data: {} }),
  );
  vi.stubGlobal('fetch', fetch);
  const item = {
    userId: '88',
    groupId: '99',
    address: '10.23.0.42',
    revision: 3,
  };
  const signal = new AbortController().signal;
  await findStaticIpOptions('users', '99', ' user ', 2, signal);
  await findStaticIpOptions('groups', '88', '组', 1, signal);
  await saveStaticIp(item);
  await removeStaticIp({
    ...item,
    username: 'QA',
    groupName: 'QA',
    addressPool: '10.23.0.0/24',
  });
  expect(fetch.mock.calls[0][0]).toContain(
    '/static-ips/users?page=2&pageSize=50&search=user&groupId=99',
  );
  expect(fetch.mock.calls[1][0]).toContain(
    '/static-ips/groups?page=1&pageSize=50&search=%E7%BB%84&userId=88',
  );
  expect(fetch.mock.calls[0][1].signal).toBe(signal);
  expect(JSON.parse(String(fetch.mock.calls[2][1].body))).toEqual(item);
  expect(fetch.mock.calls[3][0]).toContain('/static-ips/88/99?revision=3');
  const filterPath = staticIpPath('99', ' A+B ');
  expect(filterPath).toBe('/static-ips?groupId=99&search=A%2BB');
  await exportStaticIps('99', ' A+B ');
  expect(fetch.mock.calls[4][0]).toBe(
    `/api/admin/v1${filterPath.replace('?', '/export?')}`,
  );
});

it('uploads unchanged UTF-8 CSV bytes with session protection', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json({ success: true, data: { count: 1 } })),
  );
  setIdentity({
    id: '1',
    username: 'test',
    role: 'Admin',
    csrfToken: 'qa-only',
  });
  const file = new File([csvTemplate, 'user,group,10.23.0.42\r\n'], 'r.csv');
  expect(csvTemplate).toBe('\uFEFFusername,group,ip\r\n');
  await expect(uploadStaticIps(file)).resolves.toEqual({ count: 1 });
  expect(fetch).toHaveBeenCalledWith(
    '/api/admin/v1/static-ips/import',
    expect.objectContaining({
      method: 'POST',
      body: file,
      headers: expect.objectContaining({
        'Content-Type': 'text/csv;charset=utf-8',
        'X-CSRF-Token': 'qa-only',
      }),
    }),
  );
});
