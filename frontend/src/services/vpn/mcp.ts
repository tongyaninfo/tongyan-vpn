import { api } from './api';

export type McpMode = 'read' | 'readwrite';
export interface McpSettings {
  instanceId: string;
  instanceName: string;
  enabled: boolean;
  retentionDays: number;
  revision: number;
  httpPort: number | null;
  lastCleanupUtc: string | null;
  cleanupError: string | null;
  auditError: string | null;
}
export interface McpTool {
  name: string;
  group: string;
  title: string;
  description: string;
  write: boolean;
  inputSchema: unknown;
  requiresScope?: string | null;
}
export interface McpKeyInput {
  name: string;
  mode: McpMode;
  scopes: string[];
  expiresUtc: string | null;
}
export interface McpKey extends McpKeyInput {
  id: string;
  prefix: string;
  createdUtc: string;
  createdBy: string;
  revokedUtc: string | null;
  revision: number;
  lastUsedUtc: string | null;
}
export interface McpCall {
  id: string;
  instanceId: string;
  instanceName: string;
  keyId: string | null;
  keyName: string | null;
  startedUtc: string;
  finishedUtc: string | null;
  sourceIp: string;
  httpMethod: string;
  method: string | null;
  tool: string | null;
  status: number | null;
  success: boolean | null;
  durationMs: number | null;
}
export interface McpCallDetail {
  call: McpCall;
  url: string;
  peerIp?: string | null;
  businessAuditIds?: string[];
  requestHeaders: string;
  requestBody: string;
  responseHeaders: string | null;
  responseBody: string | null;
}
export interface McpFilters {
  keyId?: string;
  tool?: string;
  sourceIp?: string;
  success?: 'true' | 'false';
  from?: string;
  to?: string;
}
export const getMcpSettings = (signal?: AbortSignal) =>
  api<McpSettings>('/mcp/settings', 'GET', undefined, signal);
export const getMcpTools = (signal?: AbortSignal) =>
  api<McpTool[]>('/mcp/tools', 'GET', undefined, signal);
export const saveMcpSettings = (
  settings: Pick<McpSettings, 'enabled' | 'retentionDays' | 'revision'>,
  confirmed: boolean,
) =>
  api<McpSettings>('/mcp/settings', 'PUT', {
    enabled: settings.enabled,
    retentionDays: settings.retentionDays,
    revision: settings.revision,
    confirmed,
  });
export const createMcpKey = (input: McpKeyInput) =>
  api<{ key: McpKey; secret: string }>('/mcp/keys', 'POST', input);
export const revokeMcpKey = (row: McpKey) =>
  api(`/mcp/keys/${encodeURIComponent(row.id)}/revoke`, 'POST', {
    revision: row.revision,
  });
export const deleteMcpKey = (row: McpKey) =>
  api(
    `/mcp/keys/${encodeURIComponent(row.id)}?revision=${row.revision}`,
    'DELETE',
  );
export const getMcpConnectionIdentity = (
  row: Pick<McpKey, 'id' | 'revision'>,
) =>
  api<Pick<McpSettings, 'instanceId' | 'instanceName'>>(
    `/mcp/keys/${encodeURIComponent(row.id)}/connection-instruction`,
    'POST',
    { revision: row.revision },
  );
export const getMcpCall = (id: string, signal?: AbortSignal) =>
  api<McpCallDetail>(
    `/mcp/calls/${encodeURIComponent(id)}`,
    'GET',
    undefined,
    signal,
  );

export function mcpCallsPath(filters: McpFilters) {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(filters)) {
    if (value?.trim()) query.set(name, value.trim());
  }
  return `/mcp/calls${query.size ? `?${query.toString()}` : ''}`;
}
export function mcpKeyState(
  key: Pick<McpKey, 'revokedUtc' | 'expiresUtc'>,
  now = Date.now(),
) {
  if (key.revokedUtc) return 'revoked';
  if (key.expiresUtc && Date.parse(key.expiresUtc) <= now) return 'expired';
  return 'active';
}
export function mcpEndpoint(origin: string) {
  return new URL('/mcp', origin).href;
}
export function mcpHttpEndpoint(origin: string, port: number) {
  const url = new URL('/mcp', origin);
  url.protocol = 'http:';
  url.port = String(port);
  return url.href;
}
// 注册名按安装标识固定。标题仅作为 JSON 数据传递，避免同名实例覆盖或生成可执行的 shell 片段。
export function mcpRegistration(
  settings: Pick<McpSettings, 'instanceId' | 'instanceName'>,
  keyId: string,
  origin: string,
) {
  const id = settings.instanceId;
  if (!/^[a-zA-Z0-9_-]+$/.test(id) || !/^[0-9]+$/.test(keyId))
    throw new Error('Invalid MCP identity');
  return {
    registrationName: `tongyan-vpn-${id}`,
    instanceTitle: settings.instanceName,
    expectedInstanceId: id,
    transport: 'streamable-http',
    url: mcpEndpoint(origin),
    authorization: {
      scheme: 'Bearer',
      environmentVariable: `TONGYAN_VPN_${id.replaceAll('-', '_')}_KEY_${keyId}`,
    },
  };
}
export function permittedScopes(
  catalog: McpTool[],
  requested: Iterable<string>,
  mode: McpMode,
  previous: readonly string[] = [],
) {
  const selected = new Set(requested);
  const removed = new Set(previous.filter((name) => !selected.has(name)));
  const tools = new Map(catalog.map((tool) => [tool.name, tool]));
  const allowed = new Set<string>();
  for (const name of selected) {
    const prerequisites = new Set<string>();
    let current: string | null = name;
    // 组合操作可能依赖搜索结果以外的工具。显式取消基础项时，不被仍选中的组合重新补回。
    while (current) {
      const tool: McpTool | undefined = tools.get(current);
      if (
        !tool ||
        removed.has(current) ||
        (mode === 'read' && tool.write) ||
        prerequisites.has(current)
      )
        break;
      prerequisites.add(current);
      current = tool.requiresScope || null;
    }
    if (!current) {
      for (const item of prerequisites) allowed.add(item);
    }
  }
  return catalog
    .filter((tool) => allowed.has(tool.name))
    .map((tool) => tool.name);
}
