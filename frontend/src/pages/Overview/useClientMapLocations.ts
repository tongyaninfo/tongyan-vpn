import { useEffect, useState } from 'react';
import {
  fetchServerMapLocation,
  type ServerMapLocation,
} from '../../services/vpn/ipLocation';
import { useIpLocations } from '../../services/vpn/useIpLocations';

export function useClientMapLocations(sourceIps: readonly string[]) {
  const locations = useIpLocations(sourceIps);
  const [serverLocation, setServerLocation] = useState<ServerMapLocation>();

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let reading = false;

    async function refresh() {
      if (reading || document.hidden || controller.signal.aborted) return;
      window.clearTimeout(timer);
      reading = true;
      let delay = 60_000;
      try {
        // 浏览器只读后台快照，公网出口探测与位置查找由管理 API 缓存。
        const result = await fetchServerMapLocation(controller.signal);
        if (controller.signal.aborted) return;
        setServerLocation(result);
        if (result.status === 'pending') delay = 2000;
      } catch {
        // 服务端位置查询暂不可用时保留已读位置，客户端飞线继续展示。
      } finally {
        reading = false;
        if (!controller.signal.aborted)
          timer = window.setTimeout(refresh, delay);
      }
    }

    void refresh();
    document.addEventListener('visibilitychange', refresh);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', refresh);
    };
  }, []);

  return { locations, serverLocation };
}
