import { api } from './api';

export const ipDatabases = [
  'CZ88',
  'ip2location',
  'ip2region',
  'dbip',
  'ipinfo',
  'geolite2',
];

export interface IpLocationSettings {
  revision: number;
  enabled: boolean;
  protocol: 'https' | 'http';
  host: string;
  port: number;
  database: string;
  timeoutSeconds: number;
}

export interface IpLocation {
  ip: string;
  status:
    | 'disabled'
    | 'private'
    | 'reserved'
    | 'network'
    | 'invalid'
    | 'pending'
    | 'busy'
    | 'failed'
    | 'resolved';
  displayName?: string;
  country?: string;
  province?: string;
  city?: string;
  district?: string;
  isp?: string;
  latitude?: number | null;
  longitude?: number | null;
}

interface LocationBatch {
  enabled: boolean;
  items: IpLocation[];
}

export interface ServerMapLocation {
  status: 'ready' | 'pending' | 'disabled' | 'unavailable';
  latitude?: number | null;
  longitude?: number | null;
  label?: string | null;
  source?: 'coordinates' | 'publicIp' | 'publicHost' | 'egress';
  updatedAtUtc?: string | null;
  stale?: boolean;
}

export const fetchServerMapLocation = (signal: AbortSignal) =>
  api<ServerMapLocation>('/ip-location/server', 'GET', undefined, signal);
export const fetchIpSettings = (signal: AbortSignal) =>
  api<IpLocationSettings>('/settings/ip-location', 'GET', undefined, signal);
export const saveIpSettings = (settings: IpLocationSettings) =>
  api<IpLocationSettings>('/settings/ip-location', 'PUT', {
    ...settings,
    host: settings.host.trim(),
  });

export async function resolveIps(ips: string[], signal: AbortSignal) {
  // 首页可能包含超过 100 个来源地址，按服务端单次请求上限分批查询。
  const maxIpsPerRequest = 100;
  const requests: Promise<LocationBatch>[] = [];
  for (let offset = 0; offset < ips.length; offset += maxIpsPerRequest) {
    const batch = ips.slice(offset, offset + maxIpsPerRequest);
    requests.push(
      api<LocationBatch>(
        '/ip-location/resolve',
        'POST',
        { ips: batch },
        signal,
      ),
    );
  }
  const batches = await Promise.all(requests);
  return {
    enabled: batches.every((batch) => batch.enabled),
    items: batches.flatMap((batch) => batch.items),
  };
}
