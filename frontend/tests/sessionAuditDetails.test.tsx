import type { PropsWithChildren } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, expect, it, vi } from 'vitest';
import zh from '../src/locales/zh-CN';
import History from '../src/pages/Sessions/History';
import ResourceDrawer from '../src/pages/Sessions/ResourceDrawer';
import type { AuditSession } from '../src/services/vpn/sessionAudit';

const { location, usePage, useRefreshQuery, useVpnRealtimeRefresh, reload } = vi.hoisted(() => {
  const reload = vi.fn();
  const result = (path: string) => ({ refresh: () => reload(path) });
  return {
    location: { search: '', state: null as { userId: string; username: string } | null },
    usePage: vi.fn((path: string) => ({
      ...result(path),
      data: { items: [], page: 1, total: 0, pageSize: 20 },
    })),
    useRefreshQuery: vi.fn((path: string) => ({ ...result(path), data: null })),
    useVpnRealtimeRefresh: vi.fn((_topic: string | null, _refresh: () => void) => {}),
    reload,
  };
});
vi.mock('@/services/vpn/realtime', () => ({ useVpnRealtimeRefresh }));
vi.mock('@/services/vpn/useRefreshQuery', () => ({ useRefreshQuery }));
vi.mock('@umijs/max', () => ({
  useIntl: () => ({ locale: 'zh-CN' }),
  useLocation: () => location,
  useNavigate: () => vi.fn(),
}));
vi.mock('@/components/common', () => ({
  useText: () => (key: keyof typeof zh) => zh[key],
  usePage,
  Heading: ({ title }: { title: string }) => <h1>{title}</h1>,
  Pager: () => null,
  Pending: () => null,
}));
vi.mock('@/components/Records', async () => import('../src/components/Records'));
vi.mock('../src/components/common', async () => import('@/components/common'));
vi.mock('@/services/vpn/api', async () => import('../src/services/vpn/api'));
vi.mock(
  '@/services/vpn/traffic',
  async () => import('../src/services/vpn/traffic'),
);
vi.mock(
  '@/services/vpn/sessionAudit',
  async () => import('../src/services/vpn/sessionAudit'),
);
vi.mock('antd', async (original) => ({
  ...(await original<typeof import('antd')>()),
  // SSR 没有抽屉挂载容器，直接渲染其内容以检查真实详情字段。
  Drawer: ({ children }: PropsWithChildren) => <section>{children}</section>,
}));

beforeEach(() => {
  vi.clearAllMocks();
  location.search = '';
  location.state = null;
});

function publishSessionAudit() {
  for (const [topic, refresh] of useVpnRealtimeRefresh.mock.calls) {
    if (topic === 'sessionAudit') refresh();
  }
}

it('shows the selected session identity fields while keeping its internal id out of the detail view', () => {
  const entry: AuditSession = {
    id: '8354187993123000011',
    userId: '891',
    username: 'same-account',
    groupId: '5',
    groupName: 'mobile-users',
    remoteAddress: '203.0.113.20',
    address: '10.0.0.7',
    startedAt: '2026-11-23T05:00:00Z',
    bytesReceived: 0,
    bytesSent: 0,
    auditState: 'collecting',
    targetCount: 0,
    gapFromUtc: null,
    gapToUtc: null,
  };
  const html = renderToStaticMarkup(
    <ResourceDrawer
      session={entry}
      filters={{ username: entry.username, targetIp: '198.51.100.27' }}
      close={() => {}}
    />,
  );
  expect(html).not.toContain(entry.id);
  expect(html).not.toContain('会话 ID');
  for (const fact of [
    entry.username,
    entry.groupName,
    entry.remoteAddress,
    entry.address,
  ])
    expect(html).toContain(fact);
  publishSessionAudit();
  expect(reload.mock.calls).toEqual([
    [`/session-history/${entry.id}/resources?page=1&pageSize=20&targetIp=198.51.100.27`],
  ]);
});

it('hides the account ID column and keeps account sessions reachable after a direct reload', () => {
  const accounts = renderToStaticMarkup(<History />);
  expect(accounts).toContain('最近会话开始时间');
  expect(accounts).not.toContain('账号 ID');
  publishSessionAudit();
  expect(reload.mock.calls).toEqual([
    ['/session-history/accounts'],
    ['/session-history/collection-status'],
  ]);

  const id = '8354187993123000011';
  location.search = `?userId=${id}`;
  for (const state of [{ userId: id, username: 'synthetic-account' }, null]) {
    location.state = state;
    vi.clearAllMocks();
    const sessions = renderToStaticMarkup(<History />);
    expect(usePage.mock.calls).toEqual([[`/session-history?userId=${id}`]]);
    expect(sessions).not.toContain(id);
    if (state) expect(sessions).toContain(state.username);
    publishSessionAudit();
    expect(reload.mock.calls).toEqual([
      [`/session-history?userId=${id}`],
      ['/session-history/collection-status'],
    ]);
  }
});
