import { afterEach, expect, it, vi } from 'vitest';
import { setIdentity } from '../src/services/vpn/api';
import {
  createMcpKey,
  deleteMcpKey,
  getMcpCall,
  getMcpConnectionIdentity,
  type McpKey,
  type McpTool,
  mcpCallsPath,
  mcpEndpoint,
  mcpHttpEndpoint,
  mcpKeyState,
  mcpRegistration,
  permittedScopes,
  revokeMcpKey,
  saveMcpSettings,
} from '../src/services/vpn/mcp';

const identity = {
  instanceName: '同名 VPN "east" / [example]',
  instanceId: 'a138-0691',
};
const read: McpTool = {
  name: 'vpn_list',
  group: 'VPN',
  title: '查询',
  description: '查询',
  write: false,
  inputSchema: {},
};
const write: McpTool = {
  ...read,
  name: 'vpn_update',
  title: '更新',
  write: true,
};

afterEach(() => {
  setIdentity(null);
  vi.unstubAllGlobals();
});
it('uses the browser origin and distinguishes same-title installations and different keys', () => {
  const origin = 'https://[2001:db8::1]:8443';
  const first = mcpRegistration(identity, '198', origin);
  const second = mcpRegistration(
    { ...identity, instanceId: 'a138-0692' },
    '198',
    origin,
  );
  const otherKey = mcpRegistration(identity, '199', origin);
  expect(first.url).toBe('https://[2001:db8::1]:8443/mcp');
  expect(mcpEndpoint('http://vpn.example.test:8181')).toBe(
    'http://vpn.example.test:8181/mcp',
  );
  expect(mcpHttpEndpoint(origin, 8181)).toBe('http://[2001:db8::1]:8181/mcp');
  expect(mcpHttpEndpoint('https://vpn.example.test:18443', 80)).toBe(
    'http://vpn.example.test/mcp',
  );
  expect(first.registrationName).not.toBe(second.registrationName);
  expect(first.authorization.environmentVariable).not.toBe(
    otherKey.authorization.environmentVariable,
  );
  expect(JSON.parse(JSON.stringify(first)).instanceTitle).toBe(
    identity.instanceName,
  );
  expect(first.expectedInstanceId).toBe(identity.instanceId);
  expect(first.registrationName).not.toContain(identity.instanceName);
});
it('only persists granted catalog leaves and drops write leaves when switching to read only', () => {
  const input = ['group:VPN', read.name, write.name, 'unknown', read.name];
  expect(permittedScopes([read, write], input, 'read')).toEqual([read.name]);
  expect(permittedScopes([read, write], input, 'readwrite')).toEqual([
    read.name,
    write.name,
  ]);
});
it('grants dependencies outside the search and removes dependents when the base is unchecked', () => {
  const combo = { ...write, name: 'update_notify', requiresScope: write.name };
  const catalog = [read, write, combo];
  const selected = permittedScopes(
    catalog,
    [read.name, combo.name],
    'readwrite',
    [read.name],
  );
  expect(selected).toEqual([read.name, write.name, combo.name]);
  // 搜索基础工具后取消它，未显示的组合保留在请求集合中，最终必须同时移除。
  expect(
    permittedScopes(catalog, [read.name, combo.name], 'readwrite', selected),
  ).toEqual([read.name]);
  expect(
    permittedScopes(catalog, [read.name, write.name], 'readwrite', selected),
  ).toEqual([read.name, write.name]);
  expect(permittedScopes(catalog, selected, 'read')).toEqual([read.name]);
  expect(permittedScopes([read, combo], [combo.name], 'readwrite')).toEqual([]);
});
it('recognizes permanent, expired and revoked keys and retains a false audit filter', () => {
  const cutoff = Date.parse('2026-11-23T08:00:00Z');
  expect(mcpKeyState({ revokedUtc: null, expiresUtc: null }, cutoff)).toBe(
    'active',
  );
  expect(
    mcpKeyState(
      { revokedUtc: null, expiresUtc: new Date(cutoff).toISOString() },
      cutoff,
    ),
  ).toBe('expired');
  expect(
    mcpKeyState(
      { revokedUtc: '2026-01-01T00:00:00Z', expiresUtc: null },
      cutoff,
    ),
  ).toBe('revoked');
  const path = new URL(
    mcpCallsPath({
      success: 'false',
      sourceIp: '2001:db8::1',
      tool: ' vpn_list ',
      keyId: '  ',
    }),
    'https://vpn.example.test',
  );
  expect(Object.fromEntries(path.searchParams)).toEqual({
    success: 'false',
    sourceIp: '2001:db8::1',
    tool: 'vpn_list',
  });
});
it('submits revisions, explicit retention confirmation and immutable key fields through the admin boundary', async () => {
  const request = vi.fn(
    async (_url: string, _init: RequestInit) =>
      new Response(JSON.stringify({ success: true, data: true })),
  );
  vi.stubGlobal('fetch', request);
  setIdentity({
    id: '1',
    username: 'operator',
    role: 'Admin',
    csrfToken: 'synthetic',
  });
  await saveMcpSettings(
    { enabled: true, retentionDays: 12, revision: 4 },
    true,
  );
  const body = {
    name: '测试',
    mode: 'read' as const,
    scopes: ['vpn_list'],
    expiresUtc: null,
  };
  await createMcpKey(body);
  const key: McpKey = {
    ...body,
    id: '156',
    prefix: 'test',
    revokedUtc: null,
    lastUsedUtc: null,
    createdUtc: '',
    createdBy: 'test',
    revision: 3,
  };
  await revokeMcpKey(key);
  await deleteMcpKey({ ...key, revision: 4 });
  await getMcpCall('581');
  await getMcpConnectionIdentity(key);
  const calls = request.mock.calls;
  expect(calls.map(([url, options]) => [url, options.method])).toEqual([
    ['/api/admin/v1/mcp/settings', 'PUT'],
    ['/api/admin/v1/mcp/keys', 'POST'],
    ['/api/admin/v1/mcp/keys/156/revoke', 'POST'],
    ['/api/admin/v1/mcp/keys/156?revision=4', 'DELETE'],
    ['/api/admin/v1/mcp/calls/581', 'GET'],
    ['/api/admin/v1/mcp/keys/156/connection-instruction', 'POST'],
  ]);
  expect(JSON.parse(String(calls[0][1].body))).toEqual({
    enabled: true,
    retentionDays: 12,
    revision: 4,
    confirmed: true,
  });
  expect(JSON.parse(String(calls[1][1].body))).toEqual(body);
  expect(JSON.parse(String(calls[2][1].body))).toEqual({ revision: 3 });
  expect(calls[0][1].headers).toMatchObject({ 'X-CSRF-Token': 'synthetic' });
});
