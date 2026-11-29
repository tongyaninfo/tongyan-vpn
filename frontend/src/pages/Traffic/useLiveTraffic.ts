import { useMemo } from 'react';
import { useVpnRealtimeDisconnected, useVpnRealtimeRefresh } from '../../services/vpn/realtime';
import { useRefreshQuery } from '../../services/vpn/useRefreshQuery';
import { getLiveTraffic, mergeSamples, type RatePoint } from '../../services/vpn/traffic';

// 总览取全站五分钟，用户页只取当页账号的一分钟。整页共用一次增量查询。
export function useLiveTraffic(ids?: string[]) {
  const query = ids?.join(',');
  const cache = useMemo(() => ({
    query,
    latest: null as string | null,
    series: {} as Record<string, RatePoint[]>,
    full: true,
  }), [query]);
  const { data, error, refresh } = useRefreshQuery(
    query === '' ? null : query ?? 'server',
    async (signal) => {
      let after = cache.full ? null : cache.latest;
      cache.full = false;
      try {
        let result = await getLiveTraffic(cache.query ?? '', after, signal);
        // 采样时钟回退表示数据面已重新开始采集，从新窗口恢复。
        if (after && (!result.latest || Date.parse(result.latest) < Date.parse(after))) {
          after = null;
          result = await getLiveTraffic(cache.query ?? '', null, signal);
        }
        const end = result.latest === null ? null : Date.parse(result.latest);
        const series: Record<string, RatePoint[]> = {};
        if (end !== null) {
          for (const id of cache.query?.split(',') ?? ['server']) {
            const points = cache.query === undefined ? result.server : result.users[id] ?? [];
            series[id] = mergeSamples(after ? cache.series[id] ?? [] : [], points, end, cache.query === undefined ? 300 : 60);
          }
        }
        if (!signal.aborted) {
          cache.latest = result.latest;
          cache.series = series;
        }
        return { end, series };
      } catch (failure) {
        cache.full = true;
        throw failure;
      }
    },
  );
  useVpnRealtimeRefresh(query === '' ? null : 'traffic', reason => {
    if (reason === 'connected') cache.full = true;
    return refresh();
  });
  const disconnected = useVpnRealtimeDisconnected();
  return { series: data?.series ?? {}, end: data?.end ?? null, failed: Boolean(error) || disconnected };
}
