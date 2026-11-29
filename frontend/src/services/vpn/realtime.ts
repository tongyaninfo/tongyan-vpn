import { HubConnectionBuilder, type HubConnection, LogLevel } from '@microsoft/signalr';
import { useEffect, useRef, useSyncExternalStore } from 'react';
import { api, ApiError, csrfHeaders, setIdentity, type Identity } from './api';

export type RealtimeTopic = 'overview' | 'sessions' | 'traffic' | 'sessionAudit';
type RefreshReason = 'changed' | 'connected';
type Listener = { topic: RealtimeTopic; refresh: (reason: RefreshReason) => void };

const listeners = new Set<Listener>();
const statusListeners = new Set<() => void>();
let connection: HubConnection | null = null;
let retry: ReturnType<typeof setTimeout> | undefined;
let disconnected = false;

function setDisconnected(value: boolean) {
  if (value === disconnected) return;
  disconnected = value;
  for (const notify of statusListeners) notify();
}

function stop() {
  const previous = connection;
  connection = null;
  clearTimeout(retry);
  retry = undefined;
  setDisconnected(false);
  if (previous) void previous.stop().catch(() => {});
}

function start() {
  const headers = csrfHeaders();
  if (connection || !listeners.size || !headers['X-CSRF-Token']) return;
  // 浏览器随同源请求携带 HttpOnly 管理会话。协商沿用现有 CSRF 头，URL 中无需携带身份凭据。
  const hub = new HubConnectionBuilder()
    .withUrl('/api/admin/v1/realtime', { headers, withCredentials: true })
    .configureLogging(LogLevel.None)
    .build();
  connection = hub;
  let delay = 1000;
  const schedule = () => {
    if (connection !== hub || retry !== undefined) return;
    setDisconnected(true);
    retry = setTimeout(() => {
      retry = undefined;
      void connect();
    }, delay);
    delay = Math.min(15000, delay * 2);
  };
  async function connect() {
    try {
      await hub.start();
      if (connection !== hub) return;
      delay = 1000;
      setDisconnected(false);
      // 协商期间也可能发生变化。每次连接成功都重新读取当前筛选条件的快照。
      for (const listener of listeners) listener.refresh('connected');
    } catch {
      if (connection !== hub) return;
      schedule();
      // 协商失败也可能是断网或代理故障。由原身份接口确认会话是否已过期。
      try {
        await api<Identity>('/auth/me');
      } catch (failure) {
        if (connection === hub && failure instanceof ApiError && failure.status === 401) {
          setIdentity(null);
          window.dispatchEvent(new Event('vpn-session-expired'));
        }
      }
    }
  }
  hub.on('refresh', (topics: unknown) => {
    if (connection !== hub || !Array.isArray(topics)) return;
    for (const listener of listeners) {
      if (topics.includes(listener.topic)) listener.refresh('changed');
    }
  });
  hub.onclose(schedule);
  void connect();
}

function changeIdentity() {
  stop();
  start();
}

function subscribe(topic: RealtimeTopic, refresh: Listener['refresh']) {
  const listener = { topic, refresh };
  if (!listeners.size) window.addEventListener('vpn-identity-changed', changeIdentity);
  listeners.add(listener);
  start();
  return () => {
    listeners.delete(listener);
    if (listeners.size) return;
    window.removeEventListener('vpn-identity-changed', changeIdentity);
    stop();
  };
}

export function useVpnRealtimeRefresh(topic: RealtimeTopic | null, refresh: (reason: RefreshReason) => unknown) {
  const latest = useRef(refresh);
  useEffect(() => { latest.current = refresh; }, [refresh]);
  useEffect(() => {
    if (topic) return subscribe(topic, reason => latest.current(reason));
  }, [topic]);
}

function observeStatus(notify: () => void) {
  statusListeners.add(notify);
  return () => { statusListeners.delete(notify); };
}

export function useVpnRealtimeDisconnected() {
  return useSyncExternalStore(observeStatus, () => disconnected, () => false);
}
