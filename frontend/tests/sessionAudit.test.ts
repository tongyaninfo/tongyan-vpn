import { expect, it } from 'vitest';
import {
  auditFilters,
  auditPath,
  auditResourcePath,
} from '../src/services/vpn/sessionAudit';

it('keeps accounts distinct by immutable id and scopes destination details to each session', () => {
  const selection = {
    username: 'demo',
    sourceIp: '192.0.2.1',
    targetIp: '198.51.100.9',
  };
  const url = auditPath('/session-history', selection, '1234567890123456789');
  expect(new URL(url, 'https://vpn.test').searchParams.get('userId')).toBe(
    '1234567890123456789',
  );
  expect(auditResourcePath('101', selection, 1)).toBe(
    '/session-history/101/resources?page=1&pageSize=20&targetIp=198.51.100.9',
  );
  expect(auditResourcePath('102', selection, 2)).toBe(
    '/session-history/102/resources?page=2&pageSize=20&targetIp=198.51.100.9',
  );
});
it('converts Shanghai minute filters to a half-open UTC interval and permits open bounds', () => {
  expect(
    auditFilters({
      from: '2026-11-22T23:59',
      to: '2026-11-23T00:00',
      username: ' demo ',
    }),
  ).toEqual({
    from: '2026-11-22T15:59:00.000Z',
    to: '2026-11-22T16:00:00.000Z',
    username: 'demo',
  });
  expect(auditFilters({ to: '2026-11-23T00:00' })).toEqual({
    to: '2026-11-22T16:00:00.000Z',
  });
  expect(
    auditFilters({ from: '2026-11-23T00:00', to: '2026-11-23T00:00' }),
  ).toBeNull();
  expect(auditFilters({ from: '2026-11-23T00:00:51' })).toBeNull();
});
