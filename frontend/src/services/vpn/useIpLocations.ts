import { useEffect, useState } from 'react';
import { type IpLocation, resolveIps } from './ipLocation';

export function useIpLocations(
  sourceIps: readonly string[],
  refreshVersion = 0,
) {
  // 同一来源的多条记录共用归属地，列表重新排序时不重复查询。
  const addresses = [
    ...new Set(sourceIps.map((ip) => ip.trim()).filter(Boolean)),
  ]
    .sort()
    .join('\n');
  const [data, setData] = useState<Map<string, IpLocation>>();

  useEffect(() => {
    void refreshVersion;
    if (!addresses) {
      setData(undefined);
      return;
    }
    const controller = new AbortController();
    const list = addresses.split('\n');
    const requested = new Set(list);
    // 查询范围变化时保留仍在范围内的来源位置，避免重复显示待解析状态。
    setData(
      (previous) =>
        previous && new Map([...previous].filter(([ip]) => requested.has(ip))),
    );
    let timer: number | undefined;
    let finished = false;
    let reading = false;

    async function refresh() {
      if (reading || finished || document.hidden || controller.signal.aborted)
        return;
      reading = true;
      window.clearTimeout(timer);
      let pending = false;
      try {
        const result = await resolveIps(list, controller.signal);
        if (controller.signal.aborted) return;
        const items = result.enabled ? result.items : [];
        setData(new Map(items.map((item) => [item.ip, item])));
        pending = items.some(
          (item) => item.status === 'pending' || item.status === 'busy',
        );
        finished = !pending;
      } catch {
        // 调用短暂失败时保留已解析的位置，稍后重试。
        if (!controller.signal.aborted)
          timer = window.setTimeout(refresh, 15_000);
      } finally {
        reading = false;
        if (pending && !controller.signal.aborted)
          timer = window.setTimeout(refresh, 2000);
      }
    }

    void refresh();
    document.addEventListener('visibilitychange', refresh);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, [addresses, refreshVersion]);

  return data;
}
