import { useIntl } from '@umijs/max';
import { Alert, Button, Pagination, Spin } from 'antd';
import { type ReactNode, useEffect, useState } from 'react';
import feedback from '@/locales/feedback';
import type messages from '@/locales/zh-CN';
import { ApiError, listPage } from '@/services/vpn/api';
import { useRefreshQuery } from '../services/vpn/useRefreshQuery';
export function useText() {
  const intl = useIntl();
  return (
    id: keyof typeof messages,
    values?: Record<string, string | number>,
  ) => intl.formatMessage({ id }, values);
}
type MessageKey = keyof typeof messages;
// 存量接口的参数错误和冲突共用错误码，按已知业务文案保留更具体的本地化原因。
const validationDetails = new Map<string, MessageKey>(
  Object.entries(feedback['zh-CN'])
    .filter(([id]) => id.startsWith('validation.'))
    .map(([id, text]) => [text, id as MessageKey]),
);
for (const [text, key] of [
  ['口令长度必须在 9 到 128 个字符之间。', 'passwordHint'],
  ['VPN 端口超出范围。', 'invalidPort'],
  ['管理 HTTPS 端口须在 1 至 65535 之间。', 'managementPortRange'],
  ['管理 HTTPS 端口与 VPN 或 MCP 端口冲突。', 'validation.managementPortConflict'],
  ['VPN 与管理服务端口不能相同。', 'validation.managementPortConflict'],
  ['强制下线须二次确认并填写原因。', 'disconnectHint'],
  ['会话标识无效。', 'validation.identifier'],
  ['PEM 证书或配套私钥格式无效。', 'validation.pemInvalid'],
  ['请同时提供有效的 PEM 证书与配套私钥。', 'validation.pemPair'],
  ['证书或配套私钥无效。', 'validation.pemInvalid'],
  ['HTTPS 证书链或私钥无法用于 TLS。', 'validation.pemInvalid'],
  ['请先在系统设置中配置有效的 VPN 接入主机名，再上传客户端文件。', 'clientHostRequired'],
  ['请先在系统设置中配置有效的 VPN 接入主机名，再上传或启用客户端文件。', 'clientHostRequired'],
  ['同一操作系统和指令集只能启用一个客户端。', 'clientDuplicate'],
  ['同一本地文件名只能配置一次。', 'clientDuplicateFile'],
  ['请输入完整的 IPv4 或 IPv6 地址。', 'security.ipHint'],
  ['本地文件名须为有效的单个文件名，且不超过 255 个 UTF-8 字节。', 'clientInvalidLocalName'],
] as const)
  validationDetails.set(text, key);

function errorTextKey(error: unknown): MessageKey {
  if (!(error instanceof ApiError)) return 'networkError';
  if (error.code === 'CLIENT_FILE_TOO_LARGE') return 'clientUploadSize';
  if (error.code === 'INVALID_FILE') return 'badFile';
  if (error.code === 'LISTENER_PORT_IN_USE') return 'bindInUse';
  if (error.code === 'LISTENER_BIND_FAILED') return 'bindFailed';
  if (error.code === 'LISTENER_UNAVAILABLE') return 'listenerUnavailable';
  if (error.code === 'INVALID_KEY_EXTENSION') return 'keyExtensionError';
  if (
    error.code === 'DISCONNECT_UNCONFIRMED' ||
    error.message === '数据面未确认会话释放。'
  )
    return 'disconnectUnconfirmed';
  if (error.code === 'VALIDATION_FAILED' || error.code === 'STATE_CONFLICT') {
    const detail = validationDetails.get(error.message);
    if (detail) return detail;
  }
  const key = `error.${error.code}`;
  return Object.hasOwn(feedback['zh-CN'], key)
    ? (key as MessageKey)
    : 'networkError';
}
export function ErrorBox({
  error,
  retry,
  businessDetail = false,
}: {
  error: unknown;
  retry?: () => void;
  businessDetail?: boolean;
}) {
  const t = useText();
  // 批量导入的行号和地址池冲突对象由服务端给出，已有本地化的校验消息继续使用翻译。
  const detail = businessDetail && error instanceof ApiError &&
    [400, 404, 409, 413, 415, 422].includes(error.status) &&
    !validationDetails.has(error.message) && error.message;
  return (
    <Alert
      type="error"
      showIcon
      title={detail || t(errorTextKey(error))}
      action={
        retry && (
          <Button size="small" onClick={retry}>
            {t('retry')}
          </Button>
        )
      }
    />
  );
}
export function Heading({
  title,
  action,
}: {
  title: string;
  action?: ReactNode;
}) {
  return (
    <header className="page-heading">
      <h1>{title}</h1>
      <div className="toolbar">{action}</div>
    </header>
  );
}
export function Pending() {
  const t = useText();
  return (
    <div className="pending" role="status">
      <Spin /> {t('load')}
    </div>
  );
}
export function usePage<T>(path: string, pageSize = 20) {
  const [page, setPage] = useState(1);
  const { data, error, refresh } = useRefreshQuery(
    JSON.stringify([path, page, pageSize]),
    (signal) => listPage<T>(path, page, pageSize, signal),
  );
  useEffect(() => {
    if (data && page > 1 && !data.items.length) {
      setPage(Math.max(1, Math.ceil(data.total / data.pageSize)));
    }
  }, [data, page]);
  return { page, setPage, data: error ? null : data, error, refresh };
}
export function Pager({
  page,
  pageSize,
  total,
  onChange,
  showSizeChanger = false,
}: {
  page: number;
  pageSize: number;
  total: number;
  onChange: (page: number, pageSize: number) => void;
  showSizeChanger?: boolean;
}) {
  const t = useText();
  return (
    <Pagination
      className="pager"
      current={page}
      pageSize={pageSize}
      total={total}
      showTotal={(count) => t('recordsCount', { total: count })}
      showSizeChanger={showSizeChanger}
      hideOnSinglePage={!showSizeChanger}
      onChange={onChange}
    />
  );
}
export function NetworkList(value?: string) {
  return (value || '')
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);
}
