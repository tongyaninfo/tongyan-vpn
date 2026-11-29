import type { PropsWithChildren } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, expect, it, vi } from 'vitest';
import clientMap from '../src/locales/clientMap';
import overview from '../src/locales/overview';
import traffic from '../src/locales/traffic';
import base from '../src/locales/zh-CN/vpn';
import Overview from '../src/pages/Overview';
import ClientTrafficMap from '../src/pages/Overview/ClientTrafficMap';
import { ApiError } from '../src/services/vpn/api';
import type { ServerMapLocation } from '../src/services/vpn/ipLocation';

const { queries, ui } = vi.hoisted(() => ({
  queries: new Map<string, { data: unknown; error: unknown }>(),
  ui: {
    locale: 'zh-CN',
    ipAdapterEnabled: null as boolean | null,
    serverLocation: undefined as ServerMapLocation | undefined,
  },
}));

vi.mock('@/components/common', () => ({
  ErrorBox: () => <div role="alert" />,
  usePage: (path: string) => ({ ...queries.get(path), refresh: vi.fn() }),
}));
vi.mock('../src/services/vpn/useRefreshQuery', () => ({
  useRefreshQuery: (key: string | null) => ({
    data:
      key === 'ip-location' && ui.ipAdapterEnabled !== null
        ? { enabled: ui.ipAdapterEnabled }
        : null,
    error: null,
    refresh: vi.fn(),
  }),
}));
vi.mock('../src/pages/Overview/useClientMapLocations', () => ({
  useClientMapLocations: () => ({ serverLocation: ui.serverLocation }),
}));
vi.mock('@/services/vpn/api', async () => import('../src/services/vpn/api'));
// 使用真实卡片、统计和表格组件，仅替换依赖浏览器路由上下文的外层容器。
vi.mock('@ant-design/pro-components', () => ({
  PageContainer: ({ children }: PropsWithChildren) => <main>{children}</main>,
}));
vi.mock('@umijs/max', () => ({
  Link: ({ children, to }: PropsWithChildren<{ to: string }>) => (
    <a href={to}>{children}</a>
  ),
  useIntl: () => ({
    locale: ui.locale,
    formatNumber: (value: number) => String(value),
    formatMessage: ({
      id,
      defaultMessage,
    }: {
      id: string;
      defaultMessage?: string;
    }) => {
      const messages: Record<string, string> = {
        ...base,
        ...overview['zh-CN'],
        ...clientMap['zh-CN'],
        ...traffic['zh-CN'],
      };
      return messages[id] ?? defaultMessage ?? id;
    },
  }),
}));

function ready(path: string, total: number, items: unknown[] = []) {
  queries.set(path, {
    data: { items, total, page: 1, pageSize: 6 },
    error: null,
  });
}

beforeEach(() => {
  ui.locale = 'zh-CN';
  ui.ipAdapterEnabled = null;
  ui.serverLocation = undefined;
  queries.clear();
  ready('/users', 31);
  ready('/groups', 9);
  ready('/session-history', 142);
  ready('/audit', 0);
});

it('shows summary counts before live bandwidth and opens the enabled map by default', () => {
  ui.ipAdapterEnabled = true;
  ready('/sessions', 0);
  const html = renderToStaticMarkup(<Overview />);
  expect(html).toContain('aria-expanded="true"');
  const positions = [
    'href="/sessions"',
    'href="/users"',
    'href="/groups"',
    'href="/session-history"',
    `<h2>${traffic['zh-CN'].trafficBandwidth}</h2>`,
    `aria-label="${clientMap['zh-CN']['clientMap.title']}"`,
  ].map((section) => html.indexOf(section));
  expect(positions[0]).toBeGreaterThanOrEqual(0);
  for (let index = 1; index < positions.length; index += 1) {
    expect(positions[index]).toBeGreaterThan(positions[index - 1]);
  }
});

it.each([
  null,
  false,
])('starts with a collapsed map when adapter enabled is %s', (enabled) => {
  ui.ipAdapterEnabled = enabled;
  ready('/sessions', 0);
  const html = renderToStaticMarkup(<Overview />);
  const title = clientMap['zh-CN']['clientMap.title'];
  expect(html).toContain(title);
  expect(html).toContain('aria-expanded="false"');
  expect(html).not.toContain(`aria-label="${title}"`);
  expect(html).not.toContain('请配置 IP 适配器后启用地图。');
});

it('labels the configured server on the map while the empty state stays below it', () => {
  ui.serverLocation = {
    status: 'ready',
    latitude: 31.23,
    longitude: 121.47,
    label: '合成服务端',
    source: 'coordinates',
  };
  const html = renderToStaticMarkup(
    <ClientTrafficMap clients={[]} unavailable={false} />,
  );
  const [map, footer] = html.split('class="vpn-client-map-footer"');
  expect(map).toContain('title="合成服务端">合成服务端</span>');
  expect(map).not.toContain('暂无在线客户端');
  expect(footer).toContain('role="status">暂无在线客户端');
});

it('labels the schematic server with no sessions when its location is unavailable', () => {
  ui.serverLocation = { status: 'unavailable' };
  const html = renderToStaticMarkup(
    <ClientTrafficMap clients={[]} unavailable={false} />,
  );
  expect(html).toContain('>VPN 服务端（示意）</span>');
});

it('keeps the previous hover-only label for the configured server with sessions', () => {
  ui.serverLocation = {
    status: 'ready',
    latitude: 31.23,
    longitude: 121.47,
    label: '合成服务端',
  };
  const html = renderToStaticMarkup(
    <ClientTrafficMap
      unavailable={false}
      clients={[
        {
          id: '1',
          name: '合成会话',
          sourceIp: '192.0.2.10',
          groupName: '合成组',
          address: '10.0.0.2',
          startedAt: '2026-11-28T00:00:00Z',
          uploadBitsPerSecond: null,
          downloadBitsPerSecond: null,
        },
      ]}
    />,
  );
  expect(html).toContain('class="vpn-client-map-hub" data-marker="true"');
  expect(html).toContain('title="合成服务端"></span>');
});

it.each([
  ['zh-CN', '2026/11/23'],
  ['zh-TW', '2026/11/23'],
  ['en-US', '11/23/2026'],
  ['ja-JP', '2026/11/23'],
  ['ko-KR', '2026. 11. 23.'],
  ['ru-RU', '23.11.2026'],
])('renders Shanghai dates and times in both overview tables for %s', (locale, date) => {
  ui.locale = locale;
  ready('/sessions', 0);
  ready('/session-history', 1, [
    { id: '1', startedAt: '2026-11-22T17:24:30Z' },
  ]);
  ready('/audit', 1, [
    { id: '2', action: 'admin.login', occurredUtc: '2026-11-22T17:49:54Z' },
  ]);
  const html = renderToStaticMarkup(<Overview />);
  expect(html.split(date)).toHaveLength(3);
  expect(html).toContain('01:24:30');
  expect(html).toContain('01:49:54');
});

it('keeps live totals unknown for an unavailable tunnel and preserves independent results', () => {
  queries.set('/sessions', {
    data: null,
    error: new ApiError(503, 'TUNNEL_UNAVAILABLE', ''),
  });
  const html = renderToStaticMarkup(<Overview />);
  expect(html).toContain('数据面暂不可用');
  expect(html).toContain('>—</span>');
  expect(html).not.toContain('>0</span>');
  for (const total of [31, 9, 142]) expect(html).toContain(`>${total}</span>`);
  expect(html).toContain('暂无记录');
  ready('/sessions', 0);
  const recovered = renderToStaticMarkup(<Overview />);
  expect(recovered).not.toContain('数据面暂不可用');
  expect(recovered).toContain('>0</span>');
});

it('keeps session and account metrics visible when audit fails and displays a restored audit entry', () => {
  ready('/sessions', 13);
  queries.set('/audit', {
    data: null,
    error: new ApiError(503, 'STORAGE_UNAVAILABLE', ''),
  });
  const html = renderToStaticMarkup(<Overview />);
  expect(html).toContain('暂时无法读取数据');
  expect(html).not.toContain('数据面暂不可用');
  for (const total of [13, 31, 9, 142])
    expect(html).toContain(`>${total}</span>`);
  ready('/audit', 1, [
    {
      id: '42',
      actor: 'test-operator',
      action: 'group.create',
      occurredUtc: '',
    },
  ]);
  const recovered = renderToStaticMarkup(<Overview />);
  expect(recovered).not.toContain('暂时无法读取数据');
  expect(recovered).toContain('新建用户组');
  expect(recovered).toContain('test-operator');
});
