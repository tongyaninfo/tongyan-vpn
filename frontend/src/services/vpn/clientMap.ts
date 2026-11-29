import { api } from './api';

export interface ClientMapSession {
  id: string;
  name: string;
  sourceIp: string;
  groupName: string;
  address: string;
  startedAt: string;
  uploadBitsPerSecond: number | null;
  downloadBitsPerSecond: number | null;
}

interface ClientMapSnapshot {
  sampledAt: string;
  items: ClientMapSession[];
}

export const fetchClientMap = (signal: AbortSignal) =>
  api<ClientMapSnapshot>('/overview/client-map', 'GET', undefined, signal);

const units = ['b/s', 'Kb/s', 'Mb/s', 'Gb/s', 'Tb/s', 'Pb/s'];

export function formatMapBitRate(value: number | null, locale: string) {
  if (value == null || !Number.isFinite(value)) return '—';
  let scaled = value;
  let unit = 0;
  while (scaled >= 1000 && unit < units.length - 1) {
    scaled /= 1000;
    unit++;
  }
  const formatted = new Intl.NumberFormat(locale, {
    maximumFractionDigits: 2,
  }).format(scaled);
  return `${formatted} ${units[unit]}`;
}
