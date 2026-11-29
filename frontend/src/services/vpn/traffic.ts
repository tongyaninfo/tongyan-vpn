import { api } from './api';

export interface TrafficPoint {
  at: string;
  rxBytes: number;
  txBytes: number;
}

export interface LiveTraffic {
  latest: string | null;
  server: TrafficPoint[];
  users: Record<string, TrafficPoint[]>;
}

export interface TrafficHistory {
  from: string;
  to: string;
  stepSeconds: number;
  rxBytes: number;
  txBytes: number;
  rxBytesExact?: string;
  txBytesExact?: string;
  points: (TrafficPoint & { coveredSeconds: number })[];
}

export function historyTotals(data: TrafficHistory) {
  // 完整 90 天的接收/发送量可能超出 JS 安全整数。旧版仅有数值时仍可显示缩放读数。
  function exact(value: number, decimal?: string): bigint | null {
    if (decimal && /^\d{1,19}$/.test(decimal)) return BigInt(decimal);
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null;
  }
  const rx = exact(data.rxBytes, data.rxBytesExact);
  const tx = exact(data.txBytes, data.txBytesExact);
  return [
    ['trafficInBytes', data.rxBytes, rx],
    ['trafficOutBytes', data.txBytes, tx],
    [
      'trafficTotal',
      data.rxBytes + data.txBytes,
      rx !== null && tx !== null ? rx + tx : null,
    ],
  ] as const;
}

export interface RatePoint {
  at: number;
  rx: number;
  tx: number;
}

export function getLiveTraffic(
  ids: string,
  after: string | null,
  signal: AbortSignal,
) {
  const query = new URLSearchParams();
  if (ids) query.set('userIds', ids);
  if (after) query.set('after', after);
  return api<LiveTraffic>(`/traffic/live?${query}`, 'GET', undefined, signal);
}

export function getTrafficHistory(
  from: number,
  to: number,
  user: string,
  signal: AbortSignal,
) {
  const query = new URLSearchParams({
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
  });
  if (user) query.set('userId', user);
  return api<TrafficHistory>(
    `/traffic/history?${query}`,
    'GET',
    undefined,
    signal,
  );
}

export function mergeSamples(
  previous: RatePoint[],
  incoming: TrafficPoint[],
  end: number,
  seconds: number,
) {
  const cutoff = end - seconds * 1000;
  // 翻页、重新连接及边界重发时，用服务端的采样秒去重；漏掉的秒保留空档。
  const samples = new Map(
    previous.filter((p) => p.at > cutoff && p.at <= end).map((p) => [p.at, p]),
  );
  for (const point of incoming) {
    const at = Date.parse(point.at);
    if (at > cutoff && at <= end)
      samples.set(at, { at, rx: point.rxBytes * 8, tx: point.txBytes * 8 });
  }
  return [...samples.values()].sort((a, b) => a.at - b.at);
}

export function historyRates(data: TrafficHistory): RatePoint[] {
  const end = Date.parse(data.to);
  return data.points.map((point) => {
    const start = Date.parse(point.at);
    const duration = Math.min(data.stepSeconds, (end - start) / 1000);
    // 离线时段按零计入整个图点的平均带宽，最后一个图点仅使用查询范围内的时长。
    return {
      at: start + duration * 500,
      rx: (point.rxBytes * 8) / duration,
      tx: (point.txBytes * 8) / duration,
    };
  });
}

export function formatTraffic(
  value: number,
  locale: string,
  rate = false,
): string {
  return rate
    ? formatScaledTraffic(
        value,
        locale,
        ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s'],
        1000,
      )
    : formatScaledTraffic(
        value,
        locale,
        ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'],
        1024,
      );
}

export function formatDecimalTraffic(value: number, locale: string): string {
  return formatScaledTraffic(
    value,
    locale,
    ['B', 'KB', 'MB', 'GB', 'TB', 'PB'],
    1000,
  );
}

function formatScaledTraffic(
  value: number,
  locale: string,
  units: readonly string[],
  base: number,
): string {
  let index = 0;
  while (index < units.length - 1 && value >= base ** (index + 1)) index++;
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: index ? 2 : 0 }).format(value / base ** index)} ${units[index]}`;
}

export function presetRange(hours: number) {
  const to = Math.floor(Date.now() / 10000) * 10000;
  return { from: to - hours * 3600000, to };
}

// datetime-local 表达指定时区的墙上时间，让浏览器驻地与上海时区不同时仍按页面标注意图查询。
export function shanghaiInput(at: number) {
  return new Date(at + 8 * 3600000).toISOString().slice(0, 19);
}
export function readRange(start: string, end: string) {
  const from = Math.ceil(Date.parse(`${start}+08:00`) / 10000) * 10000;
  const to = Math.floor(Date.parse(`${end}+08:00`) / 10000) * 10000;
  return Number.isFinite(from) &&
    Number.isFinite(to) &&
    to > from &&
    to - from <= 90 * 86400000
    ? { from, to }
    : null;
}
