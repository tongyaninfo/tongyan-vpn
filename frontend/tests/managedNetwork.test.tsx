import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, vi } from 'vitest';
import zh from '../src/locales/zh-CN';
import ManagedNetworkPanel from '../src/pages/System/ManagedNetworkPanel';
import type { ManagedNetworkStatus, TunNameStatus } from '../src/services/vpn/api';

const query = vi.hoisted(() => vi.fn());
vi.mock('@/services/vpn/useRefreshQuery', () => ({ useRefreshQuery: query }));
vi.mock('@/services/vpn/api', async () => import('../src/services/vpn/api'));
vi.mock('@umijs/max', () => ({ useIntl: () => ({ locale: 'zh-CN' }) }));
vi.mock('@/components/common', () => ({
  useText: () => (key: keyof typeof zh) => zh[key],
  Pending: () => <div>loading</div>,
}));

const applied: ManagedNetworkStatus = {
  mode: 'managed', state: 'applied', tun: 'vpn0', egress: null, pools: 4, natRules: 2,
  lastAppliedAt: '2026-11-24T01:00:00Z', reason: null,
};
function render(
  data: ManagedNetworkStatus | null,
  error: unknown = null,
  status: TunNameStatus | null = null,
  statusError: unknown = null,
) {
  query.mockImplementation((key: string) =>
    key.startsWith('tun-name:')
      ? { data: status, error: statusError }
      : { data, error },
  );
  return renderToStaticMarkup(<ManagedNetworkPanel reload={1} />);
}

it('distinguishes last confirmed counts from the current apply result', () => {
  expect(render(applied)).toContain(zh.netApplied);
  expect(render(applied)).toContain(zh.netVerified);
  expect(render({ ...applied, state: 'failed', reason: 'network-ownership-invalid' })).toContain(zh.netOwnership);
  const failed = render({ ...applied, state: 'failed', reason: 'network-route-conflict' });
  for (const label of [zh.netFailed, zh.netRouteConflict, 'network-route-conflict', zh.netSystemEgress, '>4<', '>2<', '09:00:00']) {
    expect(failed).toContain(label);
  }
  expect(failed).not.toContain(zh.netApplied);
  for (const state of ['manual', 'pending'] as const) {
    const html = render({ ...applied, state, mode: state === 'manual' ? 'manual' : 'managed', lastAppliedAt: null });
    expect(html).toContain(state === 'manual' ? zh.netManualState : zh.netPending);
    expect(html).not.toContain('>4<');
  }
});

it('shows system routing only when a managed daemon explicitly reports a null egress', () => {
  expect(render(applied)).toContain(zh.netSystemEgress);
  const legacy = render({ ...applied, egress: 'eth0' });
  expect(legacy).toContain('eth0');
  expect(legacy).not.toContain(zh.netSystemEgress);
  expect(render({ ...applied, mode: 'manual', state: 'manual' })).not.toContain(zh.netSystemEgress);
});

it('shows unknown after a failed refresh even when the previous sample was applied', () => {
  expect(render(null)).toContain('loading');
  const offline = render(applied, new Error('offline'));
  expect(offline).toContain(zh.netUnknown);
  expect(offline).not.toContain(zh.netApplied);
  expect(offline).not.toContain(zh.netSystemEgress);
});

it('uses the actual name from the rename interface and reflects deployment restrictions', () => {
  const status: TunNameStatus = {
    name: 'tongyanvpn0',
    interfaceIndex: 21,
    editable: true,
    revision: 'c76324bb2ba24068b870ca70c95a04796',
  };
  const writable = render(applied, null, status);
  expect(writable).toContain('tongyanvpn0');
  expect(writable).not.toContain('>vpn0<');
  expect(writable).toContain('<button');
  const locked = render(applied, null, { ...status, editable: false });
  expect(locked).toContain(zh.netTunReadOnly);
  expect(locked).not.toContain('<button');
  const unavailable = render(applied, null, status, new Error('offline'));
  expect(unavailable).toContain('vpn0');
  expect(unavailable).toContain(zh.netTunSettingsUnavailable);
  expect(unavailable).not.toContain('<button');
});
