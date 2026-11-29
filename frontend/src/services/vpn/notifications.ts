import { api } from './api';
import { auditFilters } from './sessionAudit';

export interface EmailSettings {
  enabled: boolean;
  host: string;
  port: number;
  useSsl: boolean;
  tlsMode: 'implicit' | 'starttls';
  senderEmail: string;
  username: string;
  senderName: string;
  subjectPrefix: string;
  recipients: string[];
  vpnLogins: boolean;
  adminLogins: boolean;
  loginSuccess: boolean;
  loginFailure: boolean;
  lock: boolean;
  unlock: boolean;
  successMinutes: number;
  failureMinutes: number;
  hourlyLimit: number;
  hasAuthorizationCode: boolean;
  revision: number;
}
export type EmailDraft = Omit<
  EmailSettings,
  'revision' | 'hasAuthorizationCode'
> & {
  authorizationCode?: string;
  clearAuthorizationCode?: boolean;
};
export const kindLabels = {
  loginSuccess: 'mailLoginSuccess',
  loginFailure: 'mailLoginFailure',
  lock: 'mailLock',
  unlock: 'mailUnlock',
  test: 'mailTest',
  userCreated: 'mailCreated',
  userUpdated: 'mailUpdated',
} as const;
export const statusLabels = {
  pending: 'mailPending',
  sending: 'mailSending',
  retry: 'mailRetry',
  accepted: 'mailAccepted',
  failed: 'mailFailed',
  unknown: 'mailUnknown',
  suppressed: 'mailSuppressed',
} as const;
export interface MailRow {
  id: string;
  kind: keyof typeof kindLabels;
  status: keyof typeof statusLabels;
  recipient: string;
  subject: string;
  count: number;
  attempts: number;
  occurredUtc: string;
  sentUtc: string | null;
  errorCode: string | null;
  auditId: string | null;
}

// 相同故障码可对应不同阶段，只有后台已经抑制邮件时才显示取消投递。
const mailErrors = {
  SMTP_AUTH_FAILED: 'mailSmtpAuth',
  SMTP_TLS_REQUIRED: 'mailSmtpSecure',
  SMTP_TLS_FAILED: 'mailSmtpSecure',
  SMTP_PRIVATE_RELAY_REQUIRED: 'mailRelayHint',
  SMTP_CONNECTION_FAILED: 'mailSmtpConnection',
  SMTP_REJECTED: 'mailSmtpRejected',
  SMTP_TEMPORARY_REJECTION: 'mailSmtpTemporary',
  SMTP_ACK_UNKNOWN: 'mailUnknown',
  SMTP_NOT_ACCEPTED: 'mailTestFailed',
  SMTP_JOB_CHANGED: 'mailJobChanged',
  SMTP_CONFIG_CHANGED: 'mailSmtpConfig',
  SMTP_CONFIG_INVALID: 'mailSmtpConfig',
  EMAIL_CONFIG_CHANGED: 'mailSmtpConfig',
  EMAIL_CREDENTIAL_UNAVAILABLE: 'mailCredentialUnavailable',
  EMAIL_PASSWORD_UNAVAILABLE: 'mailPendingPasswordLost',
  EMAIL_USER_CHANGED: 'mailRecipientChanged',
  EMAIL_WORKER_INTERRUPTED: 'mailWorkerInterrupted',
  EMAIL_HOURLY_LIMIT: 'mailHourlyError',
  EMAIL_TEST_LIMIT: 'mailRateError',
} as const;

export function mailStatusLabel({
  status,
  errorCode,
}: Pick<MailRow, 'status' | 'errorCode'>) {
  if (
    status === 'suppressed' &&
    (errorCode === 'EMAIL_CONFIG_CHANGED' || errorCode === 'EMAIL_USER_CHANGED')
  )
    return 'mailCancelled';
  return statusLabels[status];
}

export function mailReasonLabel(
  code?: string | null,
  status?: MailRow['status'],
) {
  if (status === 'suppressed' && code === 'EMAIL_CONFIG_CHANGED')
    return 'mailCancelledSettings';
  return code && Object.hasOwn(mailErrors, code)
    ? mailErrors[code as keyof typeof mailErrors]
    : null;
}
export interface MailDetail {
  record: MailRow;
  context: {
    entry: 'vpn' | 'admin' | 'system';
    username?: string | null;
    sourceIp?: string | null;
  };
  html?: string | null;
  plainText?: string | null;
}
export const notificationPath = '/notifications';
export const getMailSettings = (signal?: AbortSignal) =>
  api<EmailSettings>(`${notificationPath}/settings`, 'GET', undefined, signal);
export const smtpConfigured = (settings: EmailSettings) =>
  !!settings.host &&
  !!settings.senderEmail &&
  (!settings.username || settings.hasAuthorizationCode);
export function saveMailSettings(draft: EmailDraft, revision: number) {
  // 授权码只随本次输入发送。禁止在关闭 TLS 或选择清除时带上表单残留的明文。
  const { authorizationCode, clearAuthorizationCode, ...settings } = draft;
  return api<EmailSettings>(`${notificationPath}/settings`, 'PUT', {
    ...settings,
    revision,
    host: settings.host.trim(),
    senderEmail: settings.senderEmail.trim(),
    username: settings.useSsl ? settings.username.trim() : '',
    senderName: settings.senderName.trim(),
    subjectPrefix: settings.subjectPrefix.trim(),
    recipients: settings.recipients.map((address) => address.trim()),
    authorizationCode:
      settings.useSsl && !clearAuthorizationCode && authorizationCode
        ? authorizationCode
        : undefined,
    clearAuthorizationCode: !!clearAuthorizationCode,
  });
}
export const testMail = (recipient: string, revision: number) =>
  api<MailDetail>(`${notificationPath}/test`, 'POST', { recipient, revision });
export const getMailDetail = (id: string, signal?: AbortSignal) =>
  api<MailDetail>(
    `${notificationPath}/messages/${encodeURIComponent(id)}`,
    'GET',
    undefined,
    signal,
  );
export interface MailFilters {
  kind?: MailRow['kind'];
  status?: MailRow['status'];
  recipient?: string;
  from?: string;
  to?: string;
}
// 与会话审计共用上海时间转换。分页和正文分开查询，列表参数不接受任意字段。
export function mailListPath(values: MailFilters) {
  const dates = auditFilters({ from: values.from, to: values.to });
  if (!dates) return null;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries({
    kind: values.kind,
    status: values.status,
    recipient: values.recipient?.trim(),
    ...dates,
  }))
    if (value) params.set(key, value);
  return `${notificationPath}/messages${params.size ? `?${params}` : ''}`;
}
