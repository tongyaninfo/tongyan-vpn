import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, vi } from 'vitest';
import zh from '../src/locales/zh-CN';
import { McpCallReport } from '../src/pages/System/Mcp/Calls';
import type { McpCallDetail } from '../src/services/vpn/mcp';

vi.mock('@umijs/max', () => ({ useIntl: () => ({ locale: 'zh-CN' }) }));
vi.mock('@/components/common', () => ({
  useText: () => (key: keyof typeof zh) => zh[key],
}));
vi.mock('@/services/vpn/api', async () => import('../src/services/vpn/api'));
vi.mock('@/services/vpn/mcp', async () => import('../src/services/vpn/mcp'));

it('shows the linked business audits and raw packets as inert text', () => {
  const detail: McpCallDetail = {
    call: {
      id: '101',
      instanceId: 'instance-a',
      instanceName: '同名 VPN',
      keyId: '56',
      keyName: '运维',
      startedUtc: '2026-11-23T12:30:00Z',
      finishedUtc: null,
      sourceIp: '192.0.2.9',
      httpMethod: 'POST',
      method: 'tools/call',
      tool: 'sample',
      status: 200,
      success: false,
      durationMs: 5,
    },
    url: '/mcp?example=query',
    peerIp: '127.0.0.1',
    requestHeaders: '{"Authorization":["Bearer synthetic"]}',
    requestBody: '<script>example()</script>',
    responseHeaders: '{"Example":["response"]}',
    responseBody: 'original result',
    businessAuditIds: ['901', '902'],
  };
  const html = renderToStaticMarkup(<McpCallReport detail={detail} />);
  for (const text of [
    '901, 902',
    '同名 VPN',
    'instance-a',
    'Bearer synthetic',
    'original result',
    'example=query',
    '192.0.2.9',
    '127.0.0.1',
    '5 ms',
    '失败',
  ])
    expect(html).toContain(text);
  expect(html).toContain('&lt;script&gt;example()&lt;/script&gt;');
  expect(html).not.toContain('<script>example()</script>');
});
