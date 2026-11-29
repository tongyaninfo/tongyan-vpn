import type { SyslogTestResult } from './syslog';
import type { MailRow } from './notifications';

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}
export interface SetupStatus {
  initialized: boolean;
  title: string;
  managementPort?: number;
}
export interface Identity {
  id: string;
  username: string;
  role: 'Admin';
  csrfToken: string;
}
export interface User {
  id: string;
  username: string;
  role: 'Admin' | 'User';
  enabled: boolean;
  allowMultiLogin: boolean;
  allowIntraGroupAccess: boolean;
  allowCrossGroupAccess: boolean;
  groupIds: string[];
  revision: number;
  lastVpnLoginIp?: string | null;
  lastVpnLoginUtc?: string | null;
  email?: string | null;
  emailNotificationQueued?: boolean;
  emailNotificationStatus?: 'queued' | 'unconfigured' | 'no-email' | 'unchanged' | 'skipped' | 'password-unavailable' | null;
}
export interface Group {
  id: string;
  name: string;
  welcomeBanner: string;
  addressPool: string;
  dns: string[];
  excludedRoutes: string[];
  allowedNetworks: string[];
  sessionTimeoutMinutes: number;
  fullTunnel: boolean;
  allowIntraGroupAccess: boolean;
  mtu: number;
  enabled: boolean;
  revision: number;
}

const allIpv4Networks = '0.0.0.0/0';

// 全量组再次切回拆分时，不能把固定的全网范围带入可编辑草稿。
export function splitNetworkDraft(group: Pick<Group, 'fullTunnel' | 'allowedNetworks'>) {
  return (group.fullTunnel
    ? group.allowedNetworks.filter((network) => network !== allIpv4Networks)
    : group.allowedNetworks).join('\n');
}

export function groupNetworkInput(fullTunnel: boolean, allowed?: string, excluded?: string) {
  // 自定义网段保留原始表达式，由服务端解析。全量范围显式使用 /0，避免被解析为 .0 简写网段。
  return {
    allowedNetworks: fullTunnel ? [allIpv4Networks] : allowed?.trim() ? [allowed] : [],
    excludedRoutes: excluded?.trim() ? [excluded] : [],
  };
}

export function expandsLegacyFullTunnel(group: Pick<Group, 'fullTunnel' | 'allowedNetworks'>) {
  return group.fullTunnel && !group.allowedNetworks.includes(allIpv4Networks);
}

export const welcomeBannerLimit = 496;
export function welcomeBannerLength(value = '') {
  // 与服务端一致：合法纯空白不显示，换行统一按 LF 计数，补充平面字符占一个码点。
  if (/^[\p{Z}\t\r\n\u0085]*$/u.test(value)) return 0;
  return Array.from(value.replace(/\r\n?/g, '\n')).length;
}

export interface TunnelSendDiagnostics {
  queueDepth: number;
  queuePeak: number;
  queueFullCount: number;
  tlsWriteCount: number;
  tlsWriteAverageMs: number | null;
  tlsWriteMaxMs: number | null;
  // 滚动升级期间，旧 Daemon 未采集的细分指标可能省略或为空。
  dataQueueCapacity?: number | null;
  dataQueueDepth?: number | null;
  dataQueuePeak?: number | null;
  processBufferBytes?: number | null;
  processBufferLimitBytes?: number | null;
  dataEnqueueAttempts?: number | null;
  dataQueueFullCount?: number | null;
  dataBudgetRejectedCount?: number | null;
  tunQueueFirstFullCount?: number | null;
  tunQueueWaitCount?: number | null;
  tunQueueWaitRecoveredCount?: number | null;
  tunQueueWaitTimeoutCount?: number | null;
  tunQueueWaitAbortedCount?: number | null;
  tunQueueWaitBudgetSkippedCount?: number | null;
  tunQueueWaitTotalMs?: number | null;
  controlEnqueueAttempts?: number | null;
  controlQueueFullCount?: number | null;
  controlBudgetRejectedCount?: number | null;
  dataQueueResidenceSamples?: number | null;
  dataQueueResidenceP99Ms?: number | null;
}
export interface RecentSessionSendDiagnostics {
  sessionId: string;
  endedAt: string;
  bytesReceived: number;
  bytesSent: number;
  sendDiagnostics: TunnelSendDiagnostics;
}
export interface Session {
  id: string;
  userId: string;
  username: string;
  groupName: string;
  address: string;
  remoteAddress: string;
  startedAt: string;
  bytesReceived: number;
  bytesSent: number;
  sendDiagnostics?: TunnelSendDiagnostics | null;
  endedAt?: string;
  reason?: string;
  channel?: string;
  authMethod?: string;
}
export interface Audit {
  id: string;
  occurredUtc: string;
  actor: string;
  action: string;
  target: string;
}
export interface CertificateName {
  commonName: string[];
  organization: string[];
  organizationalUnit: string[];
}
export interface CertificateInfo {
  subject: CertificateName;
  issuer: CertificateName;
  notBefore: string;
  notAfter: string;
  certificateSha256: string;
  publicKeySha256: string;
}
export interface Settings {
  title: string;
  vpnPort: number;
  hostname: string;
  clientHost?: string;
  certificateFingerprint: string;
  // 旧版管理 API 省略详情，当前证书无法解析时返回 null，两种情况都可显示原有指纹。
  certificateInfo?: CertificateInfo | null;
  revision: number;
}

// SMTP 等使用独立端口配置的场景只接受主机。裸 IPv6 的冒号属于地址本身。
export function validHost(value?: string): boolean {
  const host = value?.trim() || '';
  if (!host) return true;
  if (host.length > 253 || /[\s*/?#@%\\[\]]/u.test(host)) return false;
  if (host.includes(':')) {
    if (!/^[\da-f:.]+$/i.test(host)) return false;
    try { return new URL(`https://[${host}]`).hostname.startsWith('['); }
    catch { return false; }
  }
  if (/^[\d.]+$/.test(host)) {
    const octets = host.split('.');
    return octets.length === 4 && octets.every(octet => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255);
  }
  try {
    const dns = new URL(`https://${host}`).hostname.replace(/\.$/, '');
    return dns.length <= 253 && !/^[\d.]+$/.test(dns) && dns.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
  } catch { return false; }
}

export const maxVpnClientHostLength = 259;

export function parseVpnClientHost(value?: string) {
  const authority = value?.trim() ?? '';
  if (!authority || authority.length > maxVpnClientHostLength || /[\s\p{Cc}]/u.test(authority)) return null;
  let host = authority;
  let portText: string | undefined;
  if (authority.startsWith('[')) {
    const bracketed = /^\[([0-9a-f:.]+)\]:([0-9]{1,5})$/i.exec(authority);
    if (!bracketed?.[1].includes(':')) return null;
    [, host, portText] = bracketed;
  } else {
    const colon = authority.indexOf(':');
    // 裸 IPv6 整体作为地址解析，显式指定端口时必须使用方括号。
    if (colon >= 0 && colon === authority.lastIndexOf(':')) {
      host = authority.slice(0, colon);
      portText = authority.slice(colon + 1);
    }
  }
  if (!host || !validHost(host)) return null;
  const publicPort = portText == null ? null : Number(portText);
  if (portText != null && (!/^[0-9]{1,5}$/.test(portText) || !validManagementPort(publicPort))) return null;
  return { host: host.replace(/\.$/, ''), publicPort };
}

export function validVpnClientHost(value?: string) {
  return !value?.trim() || parseVpnClientHost(value) != null;
}
export interface ManagedNetworkStatus {
  mode: 'manual' | 'managed';
  state: 'manual' | 'pending' | 'applied' | 'failed';
  tun: string | null;
  // managed 下 null 表示由系统路由选择。旧版本可能返回固定接口名称。
  egress: string | null;
  reason: string | null;
  pools: number;
  natRules: number;
  lastAppliedAt: string | null;
}

export interface TunNameStatus {
  name: string;
  interfaceIndex: number;
  editable: boolean;
  revision: string;
}

export interface VpnListenerStatus {
  managementPort: number;
  configuredPort: number;
  listeningPort: number | null;
  state: 'active' | 'pending' | 'unavailable';
  revision: number;
}

export interface ManagementListenerStatus {
  configuredPort: number;
  listeningPort: number;
  revision: number;
}

export function validManagementPort(
  port: number | null | undefined,
): port is number {
  // 页面只校验端口格式，绑定权限及端口占用由服务端检查。
  return port != null && Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function vpnClientAddress(
  hostname: string,
  listenerPort: number,
  browserHost: string,
) {
  let host = hostname;
  if (host.startsWith('*.')) {
    // 通配证书本身不是接入地址；只在当前管理域名恰好匹配一层时复用它。
    const suffix = host.slice(1).toLowerCase();
    const name = browserHost.toLowerCase();
    if (
      !name.endsWith(suffix) ||
      !/^[^.]+$/.test(name.slice(0, -suffix.length))
    )
      return null;
    host = browserHost;
  }
  const endpoint = parseVpnClientHost(host);
  if (!endpoint) return null;
  const port = endpoint.publicPort ?? listenerPort;
  host = endpoint.host.includes(':') ? `[${endpoint.host}]` : endpoint.host;
  return `https://${host}${port === 443 ? '' : `:${port}`}`;
}
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly detail?: { reason?: string; syslogTest?: SyslogTestResult; emailTest?: Pick<MailRow, 'id' | 'status'> },
  ) {
    super(message);
  }
}

// 只接受测试端点给出的合成编号、带时区时间和有限传输阶段，丢弃其他故障详情。
function syslogTestReceipt(data: unknown): SyslogTestResult | undefined {
  if (!data || typeof data !== 'object') return undefined;
  const { eventId, occurredAt, stage } = data as Partial<SyslogTestResult>;
  if (
    typeof eventId !== 'string' ||
    !/^[1-9]\d{0,18}$/.test(eventId) ||
    typeof occurredAt !== 'string' ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$/.test(occurredAt) ||
    !Number.isFinite(Date.parse(occurredAt)) ||
    (stage !== 'unconfirmed' && stage !== 'local-write' && stage !== 'local-datagram' && stage !== 'relp-ack')
  )
    return undefined;
  return { eventId, occurredAt, stage };
}

// SMTP 测试未确认时只留下记录编号和状态，详情通过受保护接口按需读取。
function emailTestReceipt(data: unknown): Pick<MailRow, 'id' | 'status'> | undefined {
  if (!data || typeof data !== 'object' || !('record' in data) || !data.record || typeof data.record !== 'object') return;
  const { id, status } = data.record as Partial<MailRow>;
  if (typeof id !== 'string' || !/^[1-9]\d{0,18}$/.test(id) || !status ||
      !['pending','sending','retry','accepted','failed','unknown','suppressed'].includes(status)) return;
  return { id, status };
}

// 文件选择器的过滤条件可被绕过，提交前再核对私钥后缀与两份文件的大小。
export async function readCertificateFiles(
  cert: File | null,
  key: File | null,
) {
  if (key && !key.name.toLowerCase().endsWith('.key'))
    throw new ApiError(400, 'INVALID_KEY_EXTENSION', 'Expected a .key file.');
  if (
    !cert ||
    !key ||
    cert.size === 0 ||
    cert.size >= 128 * 1024 ||
    key.size === 0 ||
    key.size >= 32 * 1024
  )
    throw new ApiError(400, 'INVALID_FILE', 'Invalid certificate files.');
  const [certificatePem, privateKeyPem] = await Promise.all([
    cert.text(),
    key.text(),
  ]);
  return { certificatePem, privateKeyPem };
}

let csrfToken = '';
// 令牌只驻留当前页面内存，刷新时由后端会话重新签发。
export function setIdentity(identity: Identity | null) {
  const next = identity?.csrfToken ?? '';
  if (next === csrfToken) return;
  csrfToken = next;
  if (typeof window !== 'undefined') window.dispatchEvent(new Event('vpn-identity-changed'));
}
export function csrfHeaders(): Record<string, string> {
  return csrfToken ? { 'X-CSRF-Token': csrfToken } : {};
}
export async function api<T>(
  path: string,
  method = 'GET',
  body?: unknown,
  signal?: AbortSignal,
  fileContentType = 'application/octet-stream',
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  // multipart 的分隔符由浏览器生成，不能覆盖它的 Content-Type。
  const multipart = body instanceof FormData;
  const file = body instanceof Blob;
  if (file) headers['Content-Type'] = fileContentType;
  else if (body !== undefined && !multipart) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') Object.assign(headers, csrfHeaders());
  const response = await fetch(`/api/admin/v1${path}`, {
    method,
    headers,
    body: multipart || file ? body : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
    signal,
  });
  return readApiResult<T>(path, response);
}

// 文件响应与普通 API 共用失败处理，过期会话也能触发统一登录跳转。
export async function downloadFile(path: string): Promise<Blob> {
  const response = await fetch(`/api/admin/v1${path}`, {
    credentials: 'same-origin',
    cache: 'no-store',
  });
  if (!response.ok) return readApiResult<never>(path, response);
  return response.blob();
}

async function readApiResult<T>(path: string, response: Response): Promise<T> {
  const result = await response.json().catch(() => null);
  if (!response.ok || result?.success !== true) {
    if (
      response.status === 401 &&
      !path.startsWith('/auth/') &&
      typeof window !== 'undefined'
    ) {
      setIdentity(null);
      window.dispatchEvent(new Event('vpn-session-expired'));
    }
    const testFailure = path === '/settings/syslog/test' && response.status === 503;
    const receipt = testFailure ? syslogTestReceipt(result?.data) : undefined;
    const emailFailure = path === '/notifications/test' && (response.status === 503 || response.status === 429);
    const emailTest = emailFailure ? emailTestReceipt(result?.data) : undefined;
    throw new ApiError(
      response.status,
      result?.code || 'HTTP_ERROR',
      result?.message || '',
      receipt ? { syslogTest: receipt } : emailTest ? { emailTest } : !testFailure && !emailFailure && typeof result?.data?.reason === 'string'
        ? { reason: result.data.reason }
        : undefined,
    );
  }
  return result.data as T;
}
export function listPage<T>(path: string, page: number, size = 20, signal?: AbortSignal) {
  return api<Page<T>>(`${path}${path.includes('?') ? '&' : '?'}page=${page}&pageSize=${size}`, 'GET', undefined, signal);
}
export async function allGroups() {
  const rows: Group[] = [];
  for (let page = 1; ; page++) {
    const data = await listPage<Group>('/groups', page, 100);
    rows.push(...data.items);
    if (rows.length >= data.total || !data.items.length) return rows;
  }
}
export function timestamp(
  value?: string,
  locale = 'zh-CN',
  style: 'numeric' | 'full' = 'numeric',
) {
  if (!value) return '—';
  const time = new Date(value);
  if (Number.isNaN(time.valueOf())) return '—';
  const options: Intl.DateTimeFormatOptions =
    style === 'full'
      ? { dateStyle: 'full', timeStyle: 'medium' }
      : {
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        };
  return new Intl.DateTimeFormat(locale, {
    ...options,
    hourCycle: 'h23',
    timeZone: 'Asia/Shanghai',
  }).format(time);
}
