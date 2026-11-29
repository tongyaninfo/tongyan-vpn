import { api } from './api';
import { auditFilters } from './sessionAudit';

export interface SecurityEvent {
  id: string;
  occurredAt: string;
  sourceIp: string | null;
  entry: string;
  reasonCode: string;
  requestTarget: string | null;
  countsForBan: boolean;
}

export interface SecurityBan {
  id: string;
  sourceIp: string;
  bannedAt: string;
  triggerCount: number;
  triggerEventId: string;
}

export interface SecurityRule {
  windowSeconds: number;
  threshold: number;
  revision: number;
}

export type LoginEntry = 'admin' | 'vpn';

export interface LoginFailure {
  id: string;
  occurredAt: string;
  entry: LoginEntry;
  username: string | null;
  sourceIp: string | null;
  reasonCode: string;
  accountLockedUntil: string | null;
  sourceLockedUntil: string | null;
}

export interface LoginFailureFilters {
  username?: string;
  ip?: string;
  entry?: LoginEntry;
  from?: string;
  to?: string;
}

export interface LoginSecurityRule {
  accountThreshold: number;
  sourceThreshold: number;
  revision: number;
}

export interface SecurityStatus {
  available: boolean;
  savedRuleRevision: number;
  savedBanGeneration: number;
  appliedRuleRevision: number | null;
  appliedBanGeneration: number | null;
  queueDepth: number | null;
  writeFailures: number | null;
  droppedEvents: number | null;
  lastSuccessAt: string | null;
}

export const securityRuleLimits = { windowSeconds: 3600, threshold: 1000 };
export const loginFailuresEndpoint = '/security/login-failures';

export function securityListPath(list: 'events' | 'blacklist', ip: string) {
  const address = ip.trim();
  const path = `/security/${list}`;
  return address ? `${path}?${new URLSearchParams({ ip: address })}` : path;
}

export function getSecurityRule(signal: AbortSignal) {
  return api<SecurityRule>('/security/rule', 'GET', undefined, signal);
}

export function loginFailuresPath(draft: LoginFailureFilters) {
  const filters = auditFilters({
    username: draft.username,
    sourceIp: draft.ip,
    from: draft.from,
    to: draft.to,
  });
  if (!filters) return null;
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries({
    username: filters.username,
    ip: filters.sourceIp,
    entry: draft.entry,
    from: filters.from,
    to: filters.to,
  })) {
    if (value) query.set(name, value);
  }
  return query.size
    ? `${loginFailuresEndpoint}?${query}`
    : loginFailuresEndpoint;
}

export function getLoginSecurityRule(signal: AbortSignal) {
  return api<LoginSecurityRule>(
    '/security/login-rule',
    'GET',
    undefined,
    signal,
  );
}

export function saveLoginSecurityRule(rule: LoginSecurityRule) {
  return api<LoginSecurityRule>('/security/login-rule', 'PUT', rule);
}

export function saveSecurityRule(rule: SecurityRule) {
  return api<SecurityRule>('/security/rule', 'PUT', rule);
}

export function getSecurityStatus(signal: AbortSignal) {
  return api<SecurityStatus>('/security/status', 'GET', undefined, signal);
}

export function releaseSecurityBan(id: string) {
  return api<{ banGeneration: number }>(
    `/security/blacklist/${encodeURIComponent(id)}/release`,
    'POST',
    { confirmed: true },
  );
}

export function confirmedByListener(
  status: SecurityStatus | null,
  kind: 'rule' | 'blacklist',
  justSaved?: number,
) {
  if (!status?.available) return false;
  const { saved, applied } =
    kind === 'rule'
      ? { saved: status.savedRuleRevision, applied: status.appliedRuleRevision }
      : {
          saved: status.savedBanGeneration,
          applied: status.appliedBanGeneration,
        };
  // 提交成功后，先前的状态查询可能才刚返回。只有覆盖本次提交的确认才算生效。
  return applied != null && applied >= Math.max(saved, justSaved ?? saved);
}
