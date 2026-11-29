import { afterEach, expect, it, vi } from 'vitest';
import { suggestAddressPool } from '../src/services/vpn/addressPool';

afterEach(() => vi.restoreAllMocks());

it('randomly selects each eligible preferred subnet, including the example', () => {
  const random = vi.spyOn(Math, 'random');
  const excluded = [42, 43, 49, 50, 55, 56];
  const eligible = Array.from({ length: 32 }, (_, index) => index + 32).filter(
    (octet) => !excluded.includes(octet),
  );
  for (const [index, octet] of eligible.entries()) {
    random.mockReturnValue((index + 0.5) / eligible.length);
    expect(suggestAddressPool([])).toBe(`192.168.${octet}.0/24`);
  }
});

it('excludes identical, wider and narrower CIDRs, disabled groups and .0 shorthand', () => {
  vi.spyOn(Math, 'random').mockReturnValue(0);
  const groups = [
    { addressPool: '192.168.32.0/23', enabled: true },
    { addressPool: '192.168.34.252/30', enabled: false },
    { addressPool: '192.168.35.0/24', enabled: true },
    { addressPool: '192.168.36.0', enabled: true },
    { addressPool: '192.168.38.0/24', enabled: true },
  ];
  expect(suggestAddressPool(groups)).toBe('192.168.37.0/24');
});

it('selects an unused fallback subnet after all preferred subnets are covered', () => {
  const random = vi.spyOn(Math, 'random').mockReturnValue(0);
  const groups = [
    { addressPool: '192.168.0.0/16' },
    { addressPool: '10.64.0.0/16' },
    { addressPool: '10.65.0.252/30' },
    { addressPool: '10.127.255.0/25' },
  ];
  expect(suggestAddressPool(groups)).toBe('10.65.1.0/24');
  random.mockReturnValue(1 - Number.EPSILON);
  expect(suggestAddressPool(groups)).toBe('10.127.254.0/24');
});

it('returns no suggestion when all eligible subnets are occupied', () => {
  const fallback = Array.from({ length: 64 }, (_, index) => ({
    addressPool: `10.${64 + index}.0.0/16`,
  }));
  expect(
    suggestAddressPool([{ addressPool: '192.168.0.0/16' }, ...fallback]),
  ).toBeUndefined();
});

it.each([
  'not a pool',
  '10.64.0.1/24',
  '10.64.0.0/15',
  '10.64.0.0/31',
  '256.64.0.0',
  '::1',
])('returns no suggestion when an existing pool cannot be interpreted: %s', (addressPool) => {
  expect(suggestAddressPool([{ addressPool }])).toBeUndefined();
});
