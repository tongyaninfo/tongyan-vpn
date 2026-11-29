import { useCallback, useEffect, useRef, useState } from 'react';

type Snapshot<T> = { key: string | null; data: T | null; error: unknown };

// 同一查询最多有一个请求在途。期间收到的变更合并成一次补读，翻页或离开则取消旧请求。
export function useRefreshQuery<T>(key: string | null, load: (signal: AbortSignal) => Promise<T>) {
  const [snapshot, setSnapshot] = useState<Snapshot<T>>({ key, data: null, error: null });
  const reader = useRef(load);
  const current = useRef<() => Promise<void>>(async () => {});
  const refresh = useCallback(() => current.current(), []);
  useEffect(() => { reader.current = load; }, [load]);

  useEffect(() => {
    if (key === null) return;
    const controller = new AbortController();
    const read = reader.current;
    let active = Promise.resolve();
    let running = false;
    let pending = false;
    const reload = () => {
      if (running) {
        pending = true;
        return active;
      }
      running = true;
      active = (async () => {
        try {
          do {
            pending = false;
            try {
              const data = await read(controller.signal);
              if (!controller.signal.aborted) setSnapshot({ key, data, error: null });
            } catch (error) {
              if (!controller.signal.aborted) setSnapshot(old => ({ key, data: old.key === key ? old.data : null, error }));
            }
          } while (pending && !controller.signal.aborted);
        } finally {
          // 检查完补读就同步解锁，避免下一条微任务在收尾阶段到达时丢失刷新。
          running = false;
        }
      })();
      return active;
    };
    current.current = reload;
    void reload();
    return () => {
      controller.abort();
      current.current = async () => {};
    };
  }, [key]);
  return { data: snapshot.key === key ? snapshot.data : null, error: snapshot.key === key ? snapshot.error : null, refresh };
}
