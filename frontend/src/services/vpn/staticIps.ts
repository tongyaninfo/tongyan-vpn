import { api, downloadFile, type Page } from './api';
import { addressPoolRange, formatAddress, ipv4Number } from './addressPool';

export interface StaticIpOption {
  id: string;
  name: string;
  addressPool?: string | null;
}
export interface StaticIpRow {
  userId: string;
  username: string;
  groupId: string;
  groupName: string;
  addressPool: string;
  address: string;
  revision: number;
}

export type ChoiceType = 'users' | 'groups';
const path = '/static-ips';
export const csvMaxBytes = 4 * 1024 * 1024;
export const csvTemplate = '\uFEFFusername,group,ip\r\n';

export function staticIpRange(pool?: string | null) {
  const range = addressPoolRange(pool);
  if (!range) return undefined;
  // 地址池保留网络地址、网关和广播地址。跨八位组时仅预填固定的完整段。
  const first = range.network + 2;
  const last = range.broadcast - 1;
  const prefix =
    `${formatAddress(range.network)
      .split('.')
      .slice(0, Math.min(3, Math.floor(range.bits / 8)))
      .join('.')}.`;
  return {
    first,
    last,
    prefix,
    start: formatAddress(first),
    end: formatAddress(last),
  };
}

export function validStaticIp(address: string, pool?: string | null) {
  const range = staticIpRange(pool);
  const number = ipv4Number(address);
  return (
    range !== undefined &&
    number !== undefined &&
    number >= range.first &&
    number <= range.last
  );
}

export function staticIpPath(groupId?: string, search = '', exportCsv = false) {
  const qs = new URLSearchParams();
  if (groupId) qs.set('groupId', groupId);
  if (search.trim()) qs.set('search', search.trim());
  return (
    path + (exportCsv ? '/export' : '') + (qs.size ? `?${qs.toString()}` : '')
  );
}

export function findStaticIpOptions(
  kind: ChoiceType,
  memberOf: string | undefined,
  search: string,
  page: number,
  signal: AbortSignal,
) {
  const qs = new URLSearchParams({ page: String(page), pageSize: '50' });
  if (search.trim()) qs.set('search', search.trim());
  if (memberOf) qs.set(kind === 'users' ? 'groupId' : 'userId', memberOf);
  return api<Page<StaticIpOption>>(
    `${path}/${kind}?${qs}`,
    'GET',
    undefined,
    signal,
  );
}

export const saveStaticIp = (
  input: Pick<StaticIpRow, 'userId' | 'groupId' | 'address' | 'revision'>,
) => api<StaticIpRow>(path, 'POST', input);
export const removeStaticIp = ({ userId, groupId, revision }: StaticIpRow) =>
  api(
    `${path}/${encodeURIComponent(userId)}/${encodeURIComponent(groupId)}?revision=${revision}`,
    'DELETE',
  );
export const uploadStaticIps = (file: File) =>
  api<{ count: number }>(
    `${path}/import`,
    'POST',
    file,
    undefined,
    'text/csv;charset=utf-8',
  );
export const exportStaticIps = (groupId?: string, search?: string) =>
  downloadFile(staticIpPath(groupId, search, true));
