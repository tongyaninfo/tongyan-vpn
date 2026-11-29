import { api } from './api';

export type SyslogProtocol = 'udp' | 'tcp' | 'tls' | 'relp';
export type TransferStage = 'local-datagram' | 'local-write' | 'relp-ack';

export interface SyslogSettings {
  enabled: boolean;
  protocol: SyslogProtocol;
  host: string;
  port: number;
  ignoreSslErrors: boolean;
  revision: number;
  hostname: string;
}
export interface SyslogStatus {
  enabled: boolean;
  state: 'disabled' | 'idle' | 'active' | 'backoff';
  lastStage: TransferStage | null;
  lastSuccessAt: string | null;
  lastErrorCode: string | null;
  pending: number;
  paused: number;
  oldestAt: string | null;
  failed: number;
  retries: number;
  dropped: number;
  droppedBySeverity: number[];
  truncated: number;
}
export interface SyslogTestResult {
  eventId: string;
  stage: TransferStage | 'unconfirmed';
  occurredAt: string;
}

const path = '/settings/syslog';
export const syslogPort: Record<SyslogProtocol, number> = {
  udp: 514,
  tcp: 514,
  tls: 6514,
  relp: 2514,
};
export const getSyslog = () => api<SyslogSettings>(path);
export const getSyslogStatus = () => api<SyslogStatus>(`${path}/status`);
export function saveSyslog(settings: SyslogSettings) {
  const { enabled, protocol, port, revision } = settings;
  return api<SyslogSettings>(path, 'PUT', {
    enabled,
    protocol,
    host: settings.host.trim(),
    port,
    revision,
    ignoreSslErrors: protocol === 'tls' && settings.ignoreSslErrors,
  });
}
// 目的地址由后端按已保存修订号获取，测试请求只携带修订号。
export const testSyslog = (revision: number) =>
  api<SyslogTestResult>(`${path}/test`, 'POST', { revision });

// 从完整管理路由取固定页面码，嵌套页面也只上报码值，不发送 URL。
const pageCodes = new Map([
  ['/overview', 'overview'],
  ['/users', 'users'],
  ['/groups', 'groups'],
  ['/static-ips', 'static-ips'],
  ['/sessions', 'sessions'],
  ['/session-history', 'session-history'],
  ['/security/events', 'security-events'],
  ['/security/login-failures', 'security-login-failures'],
  ['/security/blacklist', 'security-blacklist'],
  ['/traffic', 'traffic'],
  ['/settings', 'settings'],
  ['/settings/clients', 'client-downloads'],
  ['/settings/backups', 'settings-backups'],
  ['/settings/mcp', 'settings-mcp'],
  ['/notifications', 'notifications'],
  ['/audit', 'audit'],
  ['/help', 'help'],
]);
const lastDiagnostic = new Map<string, number>();
export function reportUiDiagnostic(
  pathname: string,
  errorCode: 'render-failed' | 'ui-recoverable',
) {
  const pageCode = pageCodes.get(pathname);
  if (!pageCode) return;
  const key = `${pageCode}:${errorCode}`;
  const now = Date.now();
  if (now - (lastDiagnostic.get(key) ?? -Infinity) < 60_000) return;
  lastDiagnostic.set(key, now);
  // 只上传已知页面和错误枚举。诊断请求本身失败时静默，避免重复上报。
  void api(`${path}/ui`, 'POST', { pageCode, errorCode }).catch(() => {});
}
