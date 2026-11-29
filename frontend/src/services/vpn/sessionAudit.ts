import type { Page, Session } from './api';

export interface AuditAccount {
  userId: string;
  username: string;
  sessionCount: number;
  lastStartedAt: string;
}
export interface AuditSession extends Session {
  groupId: string | null;
  auditState: 'uncollected' | 'collecting' | 'partial' | 'complete';
  gapFromUtc: string | null;
  gapToUtc: string | null;
  targetCount: number | null;
}
export interface AuditResource {
  targetIp: string;
  firstSeenUtc: string;
  lastSeenUtc: string;
  packets: number;
  bytes: number;
}
export interface ResourceDetails {
  session: AuditSession;
  resources: Page<AuditResource>;
}
export interface SessionRetention {
  days: number;
  revision: number;
}
export interface AuditFilters {
  username?: string;
  groupName?: string;
  sourceIp?: string;
  targetIp?: string;
  from?: string;
  to?: string;
}

// datetime-local 固定按上海时间解释，提交 UTC 整分钟，服务端使用左闭右开区间。
export function auditFilters(draft: AuditFilters): AuditFilters | null {
  const result: AuditFilters = {};
  for (const name of [
    'username',
    'groupName',
    'sourceIp',
    'targetIp',
  ] as const) {
    const value = draft[name]?.trim();
    if (value) result[name] = value;
  }
  for (const name of ['from', 'to'] as const) {
    const value = draft[name];
    if (!value) continue;
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) return null;
    const instant = Date.parse(`${value}:00+08:00`);
    if (!Number.isFinite(instant)) return null;
    result[name] = new Date(instant).toISOString();
  }
  return result.from && result.to && result.from >= result.to ? null : result;
}
export function auditPath(
  path: string,
  filters: AuditFilters,
  userId?: string,
) {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(filters))
    if (value) query.set(name, value);
  if (userId) query.set('userId', userId);
  return query.size ? `${path}?${query}` : path;
}
export function auditResourcePath(
  sessionId: string,
  filters: AuditFilters,
  page: number,
) {
  const query = new URLSearchParams({ page: String(page), pageSize: '20' });
  // 资源始终属于选中的会话，仅透传能限定实际访问记录的筛选项。
  for (const name of ['targetIp', 'from', 'to'] as const)
    if (filters[name]) query.set(name, filters[name]);
  return `/session-history/${encodeURIComponent(sessionId)}/resources?${query}`;
}
