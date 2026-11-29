import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { csrfHeaders, setIdentity } from '../src/services/vpn/api';
import {
  useVpnRealtimeDisconnected,
  useVpnRealtimeRefresh,
} from '../src/services/vpn/realtime';
import { useRefreshQuery } from '../src/services/vpn/useRefreshQuery';

const startTransport = vi.fn<() => Promise<void>>();
class TestHub {
  readonly start = vi.fn(() => startTransport());
  readonly stop = vi.fn(async () => {});
  publish: (topics: unknown) => void = () => {};
  close: () => void = () => {};

  on(event: string, callback: typeof this.publish) {
    if (event === 'refresh') this.publish = callback;
  }

  onclose(callback: typeof this.close) {
    this.close = callback;
  }
}
const hubs: TestHub[] = [];
vi.mock('@microsoft/signalr', () => ({
  LogLevel: { None: 6 },
  HubConnectionBuilder: class {
    withUrl() {
      return this;
    }
    configureLogging() {
      return this;
    }
    build() {
      const hub = new TestHub();
      hubs.push(hub);
      return hub;
    }
  },
}));

const mounted = new Set<Root>();
function renderHook<T>(useValue: () => T) {
  // 探针不渲染节点。只向 React DOM 提供根容器和事件目标，保留真实 effect、状态与清理时序。
  const container = Object.assign(new EventTarget(), {
    nodeType: 1,
    tagName: 'DIV',
    ownerDocument: document,
  });
  const root = createRoot(container as unknown as HTMLElement);
  mounted.add(root);
  let value: T;
  function Probe() {
    value = useValue();
    return null;
  }
  const render = () =>
    act(async () => {
      root.render(createElement(Probe));
    });
  return {
    render,
    get value() {
      return value;
    },
  };
}

function login(csrfToken: string) {
  setIdentity({
    id: '123',
    username: 'synthetic-admin',
    role: 'Admin',
    csrfToken,
  });
}
function deferred<T>() {
  let resolve!: (result: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
function authResponse(status: number) {
  return Response.json({ success: status === 200, data: null }, { status });
}
const auth = vi.fn<typeof fetch>();
beforeEach(() => {
  const win = Object.assign(new EventTarget(), { HTMLIFrameElement: class {} });
  vi.stubGlobal('window', win);
  vi.stubGlobal(
    'document',
    Object.assign(new EventTarget(), { nodeType: 9, defaultView: win }),
  );
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.stubGlobal(
    'fetch',
    auth.mockReset().mockImplementation(async () => authResponse(200)),
  );
  startTransport.mockReset().mockResolvedValue(undefined);
  hubs.length = 0;
  login('test-first-identity');
});
afterEach(async () => {
  for (const root of mounted)
    await act(() => {
      root.unmount();
    });
  mounted.clear();
  setIdentity(null);
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it('shares one transport, delivers only subscribed topics and closes after the last unsubscribe', async () => {
  const overview = vi.fn(),
    traffic = vi.fn();
  let showOverview = true,
    showTraffic = true;
  const view = renderHook(() => {
    useVpnRealtimeRefresh(showOverview ? 'overview' : null, overview);
    useVpnRealtimeRefresh(showTraffic ? 'traffic' : null, traffic);
  });
  await view.render();
  expect(hubs).toHaveLength(1);
  expect(overview).toHaveBeenCalledWith('connected');
  expect(traffic).toHaveBeenCalledWith('connected');
  const [hub] = hubs;
  overview.mockClear();
  traffic.mockClear();
  hub.publish(['traffic']);
  hub.publish(['unknown']);
  hub.publish('overview');
  expect(overview).not.toHaveBeenCalled();
  expect(traffic.mock.calls).toEqual([['changed']]);
  showTraffic = false;
  await view.render();
  expect(hub.stop).not.toHaveBeenCalled();
  hub.publish(['traffic']);
  expect(traffic).toHaveBeenCalledTimes(1);
  showOverview = false;
  await view.render();
  expect(hub.stop).toHaveBeenCalledOnce();
});

it('retries the first handshake after backoff and refreshes a snapshot on connection and reconnection', async () => {
  vi.useFakeTimers();
  startTransport.mockRejectedValueOnce(new Error('offline'));
  const refresh = vi.fn();
  const view = renderHook(() => {
    useVpnRealtimeRefresh('sessionAudit', refresh);
    return useVpnRealtimeDisconnected();
  });
  await view.render();
  expect(view.value).toBe(true);
  expect(auth.mock.calls[0]?.[0]).toBe('/api/admin/v1/auth/me');
  expect(refresh).not.toHaveBeenCalled();
  await act(() => vi.advanceTimersByTimeAsync(999));
  expect(startTransport).toHaveBeenCalledOnce();
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(view.value).toBe(false);
  expect(refresh.mock.calls).toEqual([['connected']]);
  await act(() => {
    hubs[0].close();
  });
  expect(view.value).toBe(true);
  await act(() => vi.advanceTimersByTimeAsync(1000));
  expect(refresh.mock.calls).toEqual([['connected'], ['connected']]);
  expect(hubs).toHaveLength(1);
});

it('ignores previous identity messages, close events and a stale unauthorized identity check', async () => {
  vi.useFakeTimers();
  const check = deferred<Response>();
  auth.mockReturnValueOnce(check.promise);
  startTransport.mockRejectedValueOnce(new Error('old negotiation failed'));
  const expired = vi.fn(),
    refresh = vi.fn();
  window.addEventListener('vpn-session-expired', expired);
  const view = renderHook(() => useVpnRealtimeRefresh('sessions', refresh));
  await view.render();
  const [first] = hubs;
  await act(() => {
    login('test-replacement-identity');
  });
  const second = hubs[1];
  expect(first.stop).toHaveBeenCalledOnce();
  refresh.mockClear();
  first.publish(['sessions']);
  first.close();
  await act(() => {
    check.resolve(authResponse(401));
  });
  expect(csrfHeaders()['X-CSRF-Token']).toBe('test-replacement-identity');
  expect(expired).not.toHaveBeenCalled();
  expect(refresh).not.toHaveBeenCalled();
  second.publish(['sessions']);
  expect(refresh.mock.calls).toEqual([['changed']]);
  await act(() => {
    setIdentity(null);
  });
  expect(second.stop).toHaveBeenCalledOnce();
  second.publish(['sessions']);
  second.close();
  await act(() => vi.advanceTimersByTimeAsync(30000));
  expect(refresh).toHaveBeenCalledOnce();
  expect(hubs).toHaveLength(2);
  expect(startTransport).toHaveBeenCalledTimes(2);
});

it('expires the current identity and cancels retries when the session endpoint confirms 401', async () => {
  vi.useFakeTimers();
  startTransport.mockRejectedValueOnce(new Error('negotiation failed'));
  auth.mockResolvedValueOnce(authResponse(401));
  const expired = vi.fn();
  window.addEventListener('vpn-session-expired', expired);
  const view = renderHook(() => useVpnRealtimeRefresh('sessions', vi.fn()));
  await view.render();
  expect(expired).toHaveBeenCalledOnce();
  expect(csrfHeaders()).toEqual({});
  await act(() => vi.advanceTimersByTimeAsync(30000));
  expect(startTransport).toHaveBeenCalledOnce();
});

it('waits for sign-in and suppresses a late successful handshake after sign-out', async () => {
  setIdentity(null);
  const connecting = deferred<void>();
  startTransport.mockReturnValueOnce(connecting.promise);
  const refresh = vi.fn();
  const view = renderHook(() => useVpnRealtimeRefresh('overview', refresh));
  await view.render();
  expect(hubs).toHaveLength(0);
  await act(() => {
    login('test-short-lived-identity');
  });
  expect(hubs).toHaveLength(1);
  await act(() => {
    setIdentity(null);
  });
  await act(async () => {
    connecting.resolve();
  });
  expect(hubs[0].stop).toHaveBeenCalledOnce();
  expect(refresh).not.toHaveBeenCalled();
});

it('coalesces slow reads, cancels a previous page and ignores its late response', async () => {
  let key: string | null = 'page-1';
  const requests: {
    key: string | null;
    signal: AbortSignal;
    read: ReturnType<typeof deferred<string>>;
  }[] = [];
  const view = renderHook(() =>
    useRefreshQuery<string>(key, (signal) => {
      const read = deferred<string>();
      requests.push({ key, signal, read });
      return read.promise;
    }),
  );
  await view.render();
  const first = requests[0];
  void view.value.refresh();
  void view.value.refresh();
  void view.value.refresh();
  expect(requests).toHaveLength(1);
  await act(async () => {
    first.read.resolve('first-page');
  });
  expect(requests).toHaveLength(2);
  expect(view.value.data).toBe('first-page');
  const previous = requests[1];
  key = 'page-2';
  await view.render();
  expect(previous.signal.aborted).toBe(true);
  expect(requests[2].key).toBe('page-2');
  expect(view.value.data).toBeNull();
  await act(async () => {
    requests[2].read.resolve('second-page');
  });
  await act(async () => {
    previous.read.resolve('late first-page');
  });
  expect(view.value.data).toBe('second-page');
  key = null;
  await view.render();
  await view.value.refresh();
  expect(requests).toHaveLength(3);
  expect(view.value.data).toBeNull();
});

it('does not lose an invalidation delivered as a previous read finishes', async () => {
  const first = deferred<string>();
  const read = vi
    .fn<() => Promise<string>>()
    .mockReturnValueOnce(first.promise)
    .mockResolvedValue('updated');
  const view = renderHook(() => useRefreshQuery('current', read));
  await view.render();
  // 结果处理和请求清理可能相邻运行，此时送达的下一次通知仍需补读。
  const completed = first.promise.then(() => view.value.refresh());
  await act(async () => {
    first.resolve('initial');
    await completed;
  });
  expect(read).toHaveBeenCalledTimes(2);
  expect(view.value.data).toBe('updated');
});
