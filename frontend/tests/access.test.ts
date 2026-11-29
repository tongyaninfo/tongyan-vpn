import { expect, it } from 'vitest';
import { redirectFor } from '../src/access';

it('forces setup on every entry until initialization is committed', () => {
  for (const path of ['/login', '/sessions', '/users', '/groups', '/settings', '/settings/clients', '/settings/backups', '/settings/mcp', '/notifications'])
    expect(redirectFor(path, false, null)).toBe('/setup');
  expect(redirectFor('/setup', false, null)).toBeNull();
});
it('prevents reopening setup and routes a regular user to sign-in without a redirect loop', () => {
  for (const role of [null, 'User'] as const) {
    expect(redirectFor('/setup', true, role)).toBe('/login');
    expect(redirectFor('/users', true, role)).toBe('/login');
    expect(redirectFor('/notifications', true, role)).toBe('/login');
    expect(redirectFor('/settings/clients', true, role)).toBe('/login');
    expect(redirectFor('/settings/backups', true, role)).toBe('/login');
    expect(redirectFor('/settings/mcp', true, role)).toBe('/login');
    expect(redirectFor('/login', true, role)).toBeNull();
  }
});
it('honors authenticated deep links and skips the public pages', () => {
  for (const path of [
    '/overview',
    '/sessions',
    '/users',
    '/groups',
    '/audit',
    '/settings',
    '/settings/clients',
    '/settings/backups',
    '/settings/mcp',
    '/notifications',
  ])
    expect(redirectFor(path, true, 'Admin')).toBeNull();
  expect(redirectFor('/setup', true, 'Admin')).toBe('/overview');
  expect(redirectFor('/login', true, 'Admin')).toBe('/overview');
});
